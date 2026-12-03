//
//  ReverseProxyTests.swift
//  HTTPProxyTests
//
//  End-to-end tests for ReverseProxyResponder & ReverseProxyMiddleware:
//  - Proxies requests with prefix stripping and Via/Forwarded injection
//  - Strips hop-by-hop headers (including Connection-nominated names) BEFORE stamping proxy headers
//  - Detects forwarding loops via Via (508 Loop Detected)
//  - ReverseProxyMiddleware proxies /api subtree while delegating local routes to next
//

import Foundation
import HTTPClient
import HTTPCore
import HTTPProxy
import HTTPServer
import HTTPTransport
import Testing

@Suite("HTTPProxy — ReverseProxyResponder & ReverseProxyMiddleware")
struct ReverseProxyTests {
    @Test("proxies /api, strips hop-by-hop before stamping Forwarded/Via, and detects Via loops")
    func reverseProxyEndToEnd() async throws {
        let backend = Self.makeBackend()
        try await withServer(backend) { backendPort in
            let edge = Self.makeEdge(backendPort: backendPort)
            try await withServer(edge) { edgePort in
                try await Self.verifyEdge(port: edgePort)
            }
        }
    }

    private static func makeBackend() -> Router {
        Router {
            Route.get("/hello") { req, _, _ in
                let via = req.headerFields[.via] ?? ""
                let xff = req.headerFields[.xForwardedFor] ?? ""
                let leaked =
                    HTTPFieldName("x-secret-hop").flatMap { req.headerFields[$0] } ?? "none"
                var respFields = HTTPFields()
                _ = respFields.setValue("keep-alive, x-upstream-hop", for: .connection)
                if let hop = HTTPFieldName("x-upstream-hop") {
                    _ = respFields.setValue("strip-me", for: hop)
                }
                return ServerResponse(
                    HTTPResponse(status: .ok, headerFields: respFields),
                    body: Array("via=\(via)|xff=\(xff)|leaked=\(leaked)".utf8)
                )
            }
        }
    }

    private static func makeEdge(backendPort: UInt16) -> MiddlewareChain {
        let proxy = ReverseProxyResponder(
            upstream: ProxyUpstream(host: "127.0.0.1", port: backendPort),
            stripPathPrefix: "/api",
            proxyPseudonym: "edge-1"
        )
        return MiddlewareChain(
            [ReverseProxyMiddleware(pathPrefix: "/api", proxy: proxy)],
            terminatingAt: Router {
                Route.get("/local") { _, _, _ in
                    ServerResponse(HTTPResponse(status: .ok), body: Array("local-ok".utf8))
                }
            }
        )
    }

    private static func verifyEdge(port: UInt16) async throws {
        let client = HTTPClient()
        defer { Task { await client.shutdown() } }

        let local = try await client.get("http://127.0.0.1:\(port)/local")
        #expect(String(bytes: local.body, encoding: .utf8) == "local-ok")

        var reqFields = HTTPFields()
        _ = reqFields.setValue("x-secret-hop, x-forwarded-for", for: .connection)
        if let hop = HTTPFieldName("x-secret-hop") {
            _ = reqFields.setValue("must-be-stripped", for: hop)
        }
        _ = reqFields.setValue("spoofed.ip", for: .xForwardedFor)
        let proxied = try await client.get(
            "http://127.0.0.1:\(port)/api/hello", headers: reqFields
        )
        #expect(proxied.status == .ok)
        let text = String(bytes: proxied.body, encoding: .utf8) ?? ""
        #expect(text.contains("via=1.1 edge-1"))
        #expect(text.contains("xff=127.0.0.1"))
        #expect(!text.contains("spoofed.ip"))
        #expect(text.contains("leaked=none"))
        let upstreamHop = HTTPFieldName("x-upstream-hop").flatMap { proxied.headerFields[$0] }
        #expect(upstreamHop == nil)
        #expect(proxied.headerFields[.via]?.contains("edge-1") == true)

        var loopFields = HTTPFields()
        _ = loopFields.setValue("1.1 edge-1", for: .via)
        let loopResp = try await client.get(
            "http://127.0.0.1:\(port)/api/hello", headers: loopFields
        )
        #expect(loopResp.status == .loopDetected)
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
        for _ in 0 ..< 200 {
            let bound = await transport.boundPort
            if bound != 0 {
                port = bound
                break
            }
            try await Task.sleep(for: .milliseconds(5))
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
