//
//  EdgeAndStaticParityTests.swift
//  HTTPServerTests
//
//  Verifies:
//  - RateLimitIdentity.trustedHeader(_:trusting:ipv6Prefix:) (CF-Connecting-IP fail-closed behavior)
//  - LoadSheddingMiddleware bounded waiting queue (maxQueue) & overflow 503
//  - FileResponder .zst precompressed sidecars, custom notFoundFile (404 status), and customMIMETypes
//  - SecurityHeadersMiddleware extraHeaders + registered Link / Content-Signal / Content-Disposition names
//

import Foundation
import HTTPCore
import HTTPTransport
import Testing

@testable import HTTPServer

@Suite("Edge & Static Parity — trustedHeader, bulkhead queue, FileResponder zstd/404/MIME")
struct EdgeAndStaticParityTests {
    private func makeContext(peer: String) -> RequestContext {
        RequestContext(
            connection: RequestContext.Connection(
                peer: TransportAddress(host: peer, port: 44_321),
                isSecure: true
            )
        )
    }

    @Test("RateLimitIdentity.trustedHeader trusts CF-Connecting-IP only from trusted proxy peer")
    func trustedHeaderFailClosed() async {
        let mw = RateLimitMiddleware(
            limit: 1,
            per: .seconds(60),
            identity: .trustedHeader(.cfConnectingIP, trusting: .loopback)
        )
        let responder = ClosureResponder { _, _, _ in
            ServerResponse(HTTPResponse(status: .ok), body: Array("ok".utf8))
        }
        .wrapped(by: mw)

        var reqA = HTTPRequest(method: .get, scheme: "https", authority: "x", path: "/")
        _ = reqA.headerFields.setValue("203.0.113.10", for: .cfConnectingIP)
        var reqB = HTTPRequest(method: .get, scheme: "https", authority: "x", path: "/")
        _ = reqB.headerFields.setValue("203.0.113.11", for: .cfConnectingIP)

        let loopback = makeContext(peer: "127.0.0.1")
        // Loopback proxy peer: CF-Connecting-IP separates client budgets.
        let rA1 = await responder.respond(to: reqA, body: [], context: loopback)
        let rB1 = await responder.respond(to: reqB, body: [], context: loopback)
        let rA2 = await responder.respond(to: reqA, body: [], context: loopback)
        #expect(rA1.head.status == .ok)
        #expect(rB1.head.status == .ok)
        #expect(rA2.head.status == .tooManyRequests)

        // Untrusted remote peer: forged CF-Connecting-IP is ignored and both hit peer budget.
        let untrustedCtx = makeContext(peer: "198.51.100.99")
        let u1 = await responder.respond(to: reqA, body: [], context: untrustedCtx)
        let u2 = await responder.respond(to: reqB, body: [], context: untrustedCtx)
        #expect(u1.head.status == .ok)
        #expect(u2.head.status == .tooManyRequests)

        // Multiple/comma-injected CF-Connecting-IP values fail closed to peer address.
        var forged = HTTPRequest(method: .get, scheme: "https", authority: "x", path: "/")
        _ = forged.headerFields.setValue("203.0.113.1, 203.0.113.2", for: .cfConnectingIP)
        let f1 = await responder.respond(to: forged, body: [], context: loopback)
        let f2 = await responder.respond(to: forged, body: [], context: loopback)
        #expect(f1.head.status == .ok)
        #expect(f2.head.status == .tooManyRequests)
    }

    @Test("LoadSheddingMiddleware queues up to maxQueue and sheds overflow with 503")
    func loadSheddingBoundedQueue() async {
        let mw = LoadSheddingMiddleware(
            maxInflight: 1,
            maxQueue: 1,
            targetSojourn: .seconds(10),
            interval: .seconds(10),
            retryAfterSeconds: 3
        )
        let responder = ClosureResponder { _, _, _ in
            try? await Task.sleep(for: .milliseconds(60))
            return ServerResponse(HTTPResponse(status: .ok), body: Array("ok".utf8))
        }
        .wrapped(by: mw)
        let req = HTTPRequest(method: .get, scheme: "https", authority: "x", path: "/")

        // Launch 3 concurrent requests: 1 runs, 1 waits in queue, 1 sheds immediately with 503.
        let statuses = await withTaskGroup(of: HTTPStatus.self) { group in
            for _ in 0 ..< 3 {
                group.addTask {
                    await responder.respond(to: req, body: []).head.status
                }
            }
            var result: [HTTPStatus] = []
            for await status in group {
                result.append(status)
            }
            return result
        }
        #expect(statuses.filter { $0 == .ok }.count == 2)
        #expect(statuses.filter { $0 == .serviceUnavailable }.count == 1)
    }

    @Test(
        "FileResponder serves .zst sidecars, custom 404 with status 404, and custom MIME overrides")
    func fileResponderZstdNotFoundAndMIME() async throws {
        let manager = FileManager.default
        let root = manager.temporaryDirectory
            .appendingPathComponent("fileparity-\(UUID().uuidString)")
        try manager.createDirectory(
            at: root.appendingPathComponent(".well-known"),
            withIntermediateDirectories: true
        )
        defer { try? manager.removeItem(at: root) }

        FileTree.write(
            [
                "index.html": Array("<h1>hi</h1>".utf8),
                "index.html.zst": [0x28, 0xB5, 0x2F, 0xFD, 0x00],
                "index.html.gz": [0x1F, 0x8B, 0x08, 0x00],
                "404.html": Array("<h1>custom not found</h1>".utf8),
                ".well-known/api-catalog": Array(#"{"linkset":[]}"#.utf8)
            ],
            into: root
        )

        let responder = FileResponder(
            root: root.path,
            precompressed: true,
            notFoundFile: "404.html",
            customMIMETypes: ["/.well-known/api-catalog": "application/linkset+json"]
        )

        // 1. zstd beats gzip on equal quality (br > zstd > gzip)
        var zstdReq = HTTPRequest(
            method: .get,
            scheme: "https",
            authority: "x",
            path: "/index.html"
        )
        _ = zstdReq.headerFields.setValue("gzip, zstd", for: .acceptEncoding)
        let zstdResp = await responder.respond(to: zstdReq, body: [])
        #expect(zstdResp.head.status == .ok)
        #expect(zstdResp.head.headerFields[.contentEncoding] == "zstd")
        #expect(zstdResp.body == [0x28, 0xB5, 0x2F, 0xFD, 0x00])

        // 2. Explicit higher q-value for gzip wins over zstd
        var gzReq = HTTPRequest(method: .get, scheme: "https", authority: "x", path: "/index.html")
        _ = gzReq.headerFields.setValue("zstd;q=0.5, gzip;q=0.9", for: .acceptEncoding)
        let gzResp = await responder.respond(to: gzReq, body: [])
        #expect(gzResp.head.headerFields[.contentEncoding] == "gzip")

        // 3. Missing path serves 404.html with 404 status (not 200)
        let missReq = HTTPRequest(
            method: .get,
            scheme: "https",
            authority: "x",
            path: "/does-not-exist"
        )
        let missResp = await responder.respond(to: missReq, body: [])
        #expect(missResp.head.status == .notFound)
        #expect(String(bytes: missResp.body, encoding: .utf8)?.contains("custom not found") == true)

        // 4. Custom MIME override for extension-less /.well-known/api-catalog
        let catReq = HTTPRequest(
            method: .get,
            scheme: "https",
            authority: "x",
            path: "/.well-known/api-catalog"
        )
        let catResp = await responder.respond(to: catReq, body: [])
        #expect(catResp.head.status == .ok)
        #expect(catResp.head.headerFields[.contentType] == "application/linkset+json")
    }

    @Test("SecurityHeadersMiddleware stamps extraHeaders (Link, Content-Signal) without clobbering")
    func securityHeadersExtraFields() async throws {
        let linkField = try #require(
            HTTPField(name: .link, value: #"</sitemap.xml>; rel="sitemap""#)
        )
        let signalField = try #require(
            HTTPField(name: .contentSignal, value: "search=yes, ai-input=yes, ai-train=yes")
        )
        let mw = SecurityHeadersMiddleware(
            permissionsPolicy: "camera=(), microphone=()",
            extraHeaders: [linkField, signalField]
        )
        let responder = ClosureResponder { _, _, _ in
            ServerResponse(HTTPResponse(status: .ok), body: [])
        }
        .wrapped(by: mw)
        let resp = await responder.respond(
            to: HTTPRequest(method: .get, scheme: "https", authority: "x", path: "/"),
            body: []
        )
        #expect(resp.head.headerFields[.link] == #"</sitemap.xml>; rel="sitemap""#)
        #expect(resp.head.headerFields[.contentSignal] == "search=yes, ai-input=yes, ai-train=yes")
        #expect(resp.head.headerFields[.permissionsPolicy] == "camera=(), microphone=()")
    }
}
