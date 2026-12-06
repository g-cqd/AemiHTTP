import HTTP1
import HTTP2
import HTTP3
import HTTPCore
import HTTPServer
import HTTPTransport
import Testing

@Suite("RFC 8297 Early Hints & RFC 9530 Digest Fields")
struct EarlyHintsAndDigestTests {
    @Test(
        "ContentDigest parses, serializes, negotiates Want-Content-Digest, and verifies RFC 9530 vector"
    )
    func contentDigestCodecAndRFCVector() throws {
        // RFC 9530 §2 canonical SHA-256 of `{"hello": "world"}`
        let body = Array(#"{"hello": "world"}"#.utf8)
        let header = DigestMiddleware.headerValue(for: body, algorithm: .sha256)
        #expect(header == "sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:")

        let parsed = try #require(ContentDigest.parse(header))
        #expect(parsed.count == 1)
        #expect(parsed[0].algorithm == "sha-256")
        #expect(parsed[0].bytes.count == 32)
        #expect(try ContentDigest.serialize(parsed) == header)

        // Malformed or non-byte-sequence member fails closed
        #expect(ContentDigest.parse("sha-256=\"not-a-byte-seq\"") == nil)
        #expect(ContentDigest.parse("not valid @@@") == nil)

        // Want-Content-Digest negotiation (RFC 9530 §4)
        #expect(
            ContentDigest.negotiate(wantHeader: "sha-256=3, sha-512=9") == .sha512
        )
        #expect(
            ContentDigest.negotiate(wantHeader: "sha-256=0, sha-512=5") == .sha512
        )
        #expect(
            ContentDigest.negotiate(wantHeader: "sha-256=0, md5=10") == nil
        )
        #expect(ContentDigest.parseWant("sha-256=11") == nil)
    }

    @Test(
        "DigestMiddleware verifies valid/tampered request digests and stamps negotiated response digests"
    )
    func digestMiddlewareEndToEnd() async {
        let middleware = DigestMiddleware(
            verifyRequests: true,
            requireRequestDigest: true,
            defaultResponseAlgorithm: .sha256
        )
        let echo = ClosureResponder { _, body, _ in
            ServerResponse(HTTPResponse(status: .ok), body: await body.collect())
        }

        let payload = Array("integrity-checked payload".utf8)
        let goodDigest = DigestMiddleware.headerValue(for: payload, algorithm: .sha256)

        // 1. Valid Content-Digest + Want-Content-Digest: sha-512=10
        var req = HTTPRequest(method: .post, path: "/submit")
        _ = req.headerFields.setValue(goodDigest, for: .contentDigest)
        _ = req.headerFields.setValue("sha-512=10, sha-256=2", for: .wantContentDigest)
        let okRes = await middleware.respond(
            to: req, body: .collected(payload), context: RequestContext(), next: echo
        )
        #expect(okRes.head.status == .ok)
        let stamped = okRes.head.headerFields[.contentDigest] ?? ""
        #expect(stamped.hasPrefix("sha-512=:"))
        #expect(middleware.verify(headerValue: stamped, body: payload))

        // 2. Tampered body fails closed with 400
        let badRes = await middleware.respond(
            to: req, body: .collected(Array("tampered".utf8)), context: RequestContext(), next: echo
        )
        #expect(badRes.head.status == .badRequest)

        // 3. Missing Content-Digest when required fails closed with 400
        let missingRes = await middleware.respond(
            to: HTTPRequest(method: .post, path: "/submit"),
            body: .collected(payload),
            context: RequestContext(),
            next: echo
        )
        #expect(missingRes.head.status == .badRequest)
    }

    @Test("HTTP/1.1 emits 103 Early Hints before final 200 OK and skips 1xx for HTTP/1.0")
    func earlyHintsHTTP1AndHTTP10Guard() async throws {
        #if canImport(Darwin)
            let backbone = TransportBackbone.posixKqueue
        #else
            let backbone = TransportBackbone.posixEpoll
        #endif
        let transport = try TransportFactory.make(
            TransportConfiguration(host: "127.0.0.1", port: 0, backbone: backbone)
        )
        let server = HTTPServer(
            transport: transport,
            responder: ClosureResponder { _, _, _ in
                ServerResponse(HTTPResponse(status: .ok), body: Array("<html>ok</html>".utf8))
                    .withEarlyHints(links: [
                        "</app.css>; rel=preload; as=style",
                        "</app.js>; rel=preload; as=script"
                    ])
            }
        )
        let task = Task { try? await server.run() }
        var port: UInt16 = 0
        for _ in 0 ..< 400 where port == 0 {
            port = transport.boundPort
            if port == 0 { try await Task.sleep(for: .milliseconds(5)) }
        }
        try #require(port != 0)
        defer {
            Task {
                await server.shutdown(within: .milliseconds(100))
                task.cancel()
            }
        }

        // HTTP/1.1 receives 103 Early Hints followed by 200 OK
        let conn11 = try await TCPClientConnector.connect(host: "127.0.0.1", port: port)
        try await conn11.send(
            Array("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".utf8)
        )
        var raw11: [UInt8] = []
        while let chunk = try? await conn11.receive(maxLength: 4_096), !chunk.isEmpty {
            raw11.append(contentsOf: chunk)
        }
        await conn11.close()
        let text11 = String(decoding: raw11, as: Unicode.UTF8.self)
        #expect(text11.hasPrefix("HTTP/1.1 103 Early Hints\r\n"))
        #expect(text11.contains("link: </app.css>; rel=preload; as=style"))
        #expect(text11.contains("HTTP/1.1 200 OK\r\n"))
        #expect(text11.hasSuffix("<html>ok</html>"))

        // HTTP/1.0 MUST NOT receive 103 Early Hints (RFC 9110 §15.2)
        let conn10 = try await TCPClientConnector.connect(host: "127.0.0.1", port: port)
        try await conn10.send(Array("GET / HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n".utf8))
        var raw10: [UInt8] = []
        while let chunk = try? await conn10.receive(maxLength: 4_096), !chunk.isEmpty {
            raw10.append(contentsOf: chunk)
        }
        await conn10.close()
        let text10 = String(decoding: raw10, as: Unicode.UTF8.self)
        #expect(text10.hasPrefix("HTTP/1.1 200 OK\r\n"))
        #expect(!text10.contains("103 Early Hints"))
    }

    @Test("HTTP/2 sans-I/O emits 103 Early Hints HEADERS without END_STREAM before final 200 OK")
    func earlyHintsHTTP2() throws {
        var client = HTTP2ClientConnection()
        var server = HTTP2Connection()
        _ = try server.receive(client.outboundBytes())
        _ = try client.receive(server.outboundBytes())
        _ = try server.receive(client.outboundBytes())

        let streamID = try client.sendRequest(
            HTTPRequest(method: .get, scheme: "https", authority: "example.com", path: "/page")
        )
        let serverEvents = try server.receive(client.outboundBytes())
        #expect(serverEvents.count == 1)

        var hintFields = HTTPFields()
        _ = hintFields.append("</style.css>; rel=preload; as=style", for: .link)
        try server.sendInformational(
            to: streamID,
            HTTPResponse(status: .earlyHints, headerFields: hintFields)
        )
        try server.respond(to: streamID, HTTPResponse(status: .ok), body: Array("hi".utf8))

        let clientEvents = try client.receive(server.outboundBytes())
        let has103 = clientEvents.contains { event in
            if case .informational(let sid, let status, let fields) = event {
                return sid == streamID && status == .earlyHints
                    && fields[.link] == "</style.css>; rel=preload; as=style"
            }
            return false
        }
        let has200 = clientEvents.contains { event in
            if case .responseHead(let sid, let status, _) = event {
                return sid == streamID && status == .ok
            }
            return false
        }
        #expect(has103)
        #expect(has200)
    }

    @Test("HTTP/3 sans-I/O encodes 103 Early Hints HEADERS frame before final 200 OK")
    func earlyHintsHTTP3() throws {
        var client = HTTP3ClientConnection()
        var server = HTTP3Connection()
        let sid = QUICStreamID(0)
        server.registerStream(sid, direction: .bidirectional)
        try client.sendRequest(
            streamID: sid,
            request: HTTPRequest(method: .get, scheme: "https", authority: "example.com", path: "/")
        )
        var reqBytes: [UInt8] = []
        for action in client.outbound() {
            if case .send(.id(let outID), let b, _) = action, outID == sid {
                reqBytes.append(contentsOf: b)
            }
        }
        _ = try server.receive(sid, reqBytes, fin: true)

        var hintFields = HTTPFields()
        _ = hintFields.append("</hero.avif>; rel=preload; as=image", for: .link)
        let maybeInfo = server.encodeInformational(
            to: sid, HTTPResponse(status: .earlyHints, headerFields: hintFields)
        )
        let infoFrame = try #require(maybeInfo)
        try server.respond(to: sid, HTTPResponse(status: .ok), body: Array("done".utf8))
        var finalBytes: [UInt8] = []
        for action in server.outbound() {
            if case .send(.id(let outID), let b, _) = action, outID == sid {
                finalBytes.append(contentsOf: b)
            }
        }
        let events1 = try client.receive(streamID: sid, bytes: infoFrame, fin: false)
        let events2 = try client.receive(streamID: sid, bytes: finalBytes, fin: true)
        let all = events1 + events2
        #expect(
            all.contains { event in
                if case .informational(let id, let status, let fields) = event {
                    return id == sid && status == .earlyHints
                        && fields[.link] == "</hero.avif>; rel=preload; as=image"
                }
                return false
            }
        )
        #expect(
            all.contains { event in
                if case .responseHead(let id, let status, _) = event {
                    return id == sid && status == .ok
                }
                return false
            }
        )
    }
}
