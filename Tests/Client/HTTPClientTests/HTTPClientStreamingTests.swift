//
//  HTTPClientStreamingTests.swift
//  HTTPClientTests
//
//  End-to-end tests for Phase 4a HTTPClient upgrades:
//  - Streamed chunked upload (unknown length) and known-length streamed upload
//  - Scoped streamed download (incremental chunks, keep-alive reuse on EOF, safe close on early exit)
//  - Outbound HTTPClientMiddleware composition
//  - 303 See Other (POST -> GET, body stripped) and 307 Temporary Redirect (method + body preserved)
//
import Foundation
import HTTPClient
import HTTPCore
import HTTPServer
import HTTPTestSupport
import HTTPTransport
import Testing

@Suite("HTTPClient — streamed upload/download, middleware, and 303/307 redirects")
struct HTTPClientStreamingTests {
    private struct StampMiddleware: HTTPClientMiddleware {
        let header: String

        func intercept(
            _ request: HTTPRequest,
            body: [UInt8],
            next:
                @Sendable (HTTPRequest, [UInt8]) async throws(HTTPClientError) ->
                HTTPClientResponse
        ) async throws(HTTPClientError) -> HTTPClientResponse {
            var req = request
            if let name = HTTPFieldName("x-client-mw") {
                _ = req.headerFields.setValue(header, for: name)
            }
            return try await next(req, body)
        }
    }

    @Test("streams chunked uploads and downloads incrementally without buffering")
    func streamedUploadAndDownload() async throws {
        let router = Router {
            Route.post("/echo") { _, body, _ in
                let bytes = await body.collect()
                return ServerResponse(
                    HTTPResponse(status: .ok),
                    stream: ResponseStream { writer in
                        // Stream back in 3 chunks so client receives chunked transfer coding
                        let step = max(1, bytes.count / 3)
                        var offset = 0
                        while offset < bytes.count {
                            let end = min(bytes.count, offset + step)
                            try await writer.write(Array(bytes[offset ..< end]))
                            offset = end
                        }
                    }
                )
            }
        }
        try await withServer(router) { port in
            let client = HTTPClient()
            defer { Task { await client.shutdown() } }

            let uploadStream = AsyncThrowingStream<[UInt8], any Error> { continuation in
                continuation.yield(Array("chunk-one-".utf8))
                continuation.yield(Array("chunk-two-".utf8))
                continuation.yield(Array("chunk-three".utf8))
                continuation.finish()
            }
            let req = HTTPRequest(
                method: .post, scheme: "http", authority: "127.0.0.1:\(port)", path: "/echo"
            )
            let received: [UInt8] = try await client.withResponse(
                req, body: .stream(contentLength: nil, uploadStream)
            ) { response in
                #expect(response.status == .ok)
                var out: [UInt8] = []
                while let chunk = try await response.next() {
                    out.append(contentsOf: chunk)
                }
                return out
            }
            #expect(
                String(bytes: received, encoding: .utf8) ?? "" == "chunk-one-chunk-two-chunk-three")

            // Known-length streamed upload + early exit from streaming download leaves pool healthy;
            // repeated so a race between the abandoned connection and the next request shows up.
            for round in 0 ..< 300 {
                let knownStream = AsyncThrowingStream<[UInt8], any Error> { continuation in
                    continuation.yield(Array("abcdef".utf8))
                    continuation.finish()
                }
                let firstByte: UInt8? = try await client.withResponse(
                    req, body: .stream(contentLength: 6, knownStream)
                ) { response in
                    let chunk = try await response.next()
                    return chunk?.first
                }
                #expect(firstByte == UInt8(ascii: "a"), "round \(round)")

                // A subsequent request still succeeds after early exit closed the unread socket.
                let check = try await client.execute(req, body: Array("after-early-exit".utf8))
                #expect(
                    String(bytes: check.body, encoding: .utf8) ?? "" == "after-early-exit",
                    "round \(round)")
            }
        }
    }

    /// A streaming exchange whose handler returns before the body ends must not leave its bytes on
    /// the connection: the next request on that connection would read them as its response.
    @Test(
        "A streamed response abandoned early never bleeds into the next request",
        .timeLimit(.minutes(1))
    )
    func abandonedStreamDoesNotPoisonThePool() async throws {
        let body = Array(repeating: UInt8(ascii: "x"), count: 256 * 1_024)
        let router = Router {
            Route.get("/big") { _, _, _ in
                ServerResponse(
                    HTTPResponse(status: .ok),
                    stream: ResponseStream { writer in
                        for start in stride(from: 0, to: body.count, by: 4_096) {
                            try await writer.write(Array(body[start ..< start + 4_096]))
                        }
                    }
                )
            }
            Route.get("/small") { _, _, _ in
                ServerResponse(HTTPResponse(status: .ok), body: Array("small".utf8))
            }
        }
        try await withServer(router) { port in
            var configuration = HTTPClientConfiguration()
            configuration.maxConnectionsPerHost = 1
            let client = HTTPClient(configuration: configuration)
            defer { Task { await client.shutdown() } }
            let big = HTTPRequest(
                method: .get,
                scheme: "http",
                authority: "127.0.0.1:\(port)",
                path: "/big"
            )
            for round in 0 ..< 200 {
                _ = try await client.withResponse(big) { response in
                    try await response.next()?.count ?? 0
                }
                let small = try await client.get("http://127.0.0.1:\(port)/small")
                #expect(small.body == Array("small".utf8), "round \(round)")
            }
        }
    }

    @Test("HTTPClientMiddleware intercepts outbound requests and 303/307 redirects obey RFC 9110")
    func middlewareAndRedirects() async throws {
        let router = Router {
            Route.get("/mw") { req, _, _ in
                let tag =
                    HTTPFieldName("x-client-mw").flatMap { req.headerFields[$0] } ?? "missing"
                return ServerResponse(HTTPResponse(status: .ok), body: Array(tag.utf8))
            }
            Route.post("/r303") { _, _, _ in
                var fields = HTTPFields()
                _ = fields.setValue("/landed", for: .location)
                let status303 = HTTPStatus(code: 303) ?? .found
                return ServerResponse(HTTPResponse(status: status303, headerFields: fields))
            }
            Route.get("/landed") { req, body, _ in
                let b = await body.collect()
                return ServerResponse(
                    HTTPResponse(status: .ok),
                    body: Array("\(req.method.rawValue):\(b.count)".utf8)
                )
            }
            Route.post("/r307") { _, _, _ in
                var fields = HTTPFields()
                _ = fields.setValue("/preserved", for: .location)
                return ServerResponse(
                    HTTPResponse(status: HTTPStatus(code: 307) ?? .found, headerFields: fields)
                )
            }
            Route.post("/preserved") { req, body, _ in
                let b = await body.collect()
                let text = String(bytes: b, encoding: .utf8) ?? ""
                return ServerResponse(
                    HTTPResponse(status: .ok),
                    body: Array("\(req.method.rawValue):\(text)".utf8)
                )
            }
        }
        try await withServer(router) { port in
            var config = HTTPClientConfiguration()
            config.redirectFilter = { _, _, _ in true }
            config.middleware = [StampMiddleware(header: "from-mw")]
            let client = HTTPClient(configuration: config)
            defer { Task { await client.shutdown() } }

            let mwResp = try await client.get("http://127.0.0.1:\(port)/mw")
            #expect(String(bytes: mwResp.body, encoding: .utf8) ?? "" == "from-mw")

            let r303 = try await client.execute(
                HTTPRequest(
                    method: .post, scheme: "http", authority: "127.0.0.1:\(port)", path: "/r303"
                ),
                body: Array("drop-me".utf8)
            )
            #expect(String(bytes: r303.body, encoding: .utf8) ?? "" == "GET:0")

            let r307 = try await client.execute(
                HTTPRequest(
                    method: .post, scheme: "http", authority: "127.0.0.1:\(port)", path: "/r307"
                ),
                body: Array("keep-me".utf8)
            )
            #expect(String(bytes: r307.body, encoding: .utf8) ?? "" == "POST:keep-me")
        }
    }

    @Test("configuration.userAgent = nil omits User-Agent on both buffered and streaming exchanges")
    func nilUserAgentOmitsHeader() async throws {
        let router = Router {
            Route.get("/ua") { req, _, _ in
                let ua = req.headerFields[.userAgent] ?? "<absent>"
                return ServerResponse.text(ua)
            }
        }
        try await withServer(router) { port in
            var config = HTTPClientConfiguration()
            config.userAgent = nil
            let client = HTTPClient(configuration: config)
            defer { Task { await client.shutdown() } }

            let plain = HTTPRequest(
                method: .get, scheme: "http", authority: "127.0.0.1:\(port)", path: "/ua"
            )
            let buffered = try await client.execute(plain, body: [])
            #expect(String(bytes: buffered.body, encoding: .utf8) == "<absent>")

            let streamed: String = try await client.withResponse(plain, body: .empty) { response in
                var out: [UInt8] = []
                while let chunk = try await response.next() { out.append(contentsOf: chunk) }
                return String(bytes: out, encoding: .utf8) ?? ""
            }
            #expect(streamed == "<absent>")

            var fields = HTTPFields()
            _ = fields.append("Explicit/1.0", for: .userAgent)
            let explicit = HTTPRequest(
                method: .get,
                scheme: "http",
                authority: "127.0.0.1:\(port)",
                path: "/ua",
                headerFields: fields
            )
            let echoed = try await client.execute(explicit, body: [])
            #expect(String(bytes: echoed.body, encoding: .utf8) == "Explicit/1.0")
        }
    }

    private func withServer(
        _ responder: any HTTPResponder,
        body: @Sendable (UInt16) async throws -> Void
    ) async throws {
        #if canImport(Darwin)
            let backbone = TransportBackbone.posixKqueue
        #else
            let backbone = TransportBackbone.posixEpoll
        #endif
        let transport = try TransportFactory.make(
            TransportConfiguration(host: "127.0.0.1", port: 0, backbone: backbone)
        )
        let server = HTTPServer(transport: transport, responder: responder)
        let task = Task { try await server.run() }
        var port: UInt16 = 0
        for _ in 0 ..< TestLivenessBudget.pollCount {
            let bound = transport.boundPort
            if bound != 0 {
                port = bound
                break
            }
            try await Task.sleep(for: TestLivenessBudget.pollInterval)
        }
        #expect(port != 0)
        do {
            try await body(port)
        }
        catch {
            await server.shutdown(within: .milliseconds(100))
            task.cancel()
            throw error
        }
        await server.shutdown(within: .milliseconds(100))
        task.cancel()
    }
}
