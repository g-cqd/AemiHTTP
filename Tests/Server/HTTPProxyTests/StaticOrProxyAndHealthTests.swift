//
//  StaticOrProxyAndHealthTests.swift
//  HTTPProxyTests
//
//  Verifies:
//  - StaticOrProxyResponder: direct proxy prefixes (/api, /healthz), static-first hits,
//    miss-fallback proxy on /docs, and custom 404 page on non-fallback misses.
//  - ActiveHealthCheck: marks dead/503 upstreams unhealthy so traffic routes 100% to healthy
//    upstreams, and restores them as soon as a probe returns 200.
//

import Foundation
import HTTPClient
import HTTPCore
import HTTPProxy
import HTTPServer
import HTTPTransport
import Synchronization
import Testing

@Suite("HTTPProxy — StaticOrProxyResponder & ActiveHealthCheck")
struct StaticOrProxyAndHealthTests {
    @Test(
        "routes alwaysProxyPrefixes to backend, serves static hits, falls back on /docs miss, 404s elsewhere"
    )
    func staticFirstAndFallback() async throws {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent(
            "ah-static-proxy-\(UUID().uuidString)"
        )
        let cachedDir = root.appendingPathComponent("docs/cached")
        try fm.createDirectory(at: cachedDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: root) }
        try Data("<h1>static-home</h1>".utf8).write(to: root.appendingPathComponent("index.html"))
        try Data("<h1>static-doc</h1>".utf8)
            .write(to: cachedDir.appendingPathComponent("index.html"))
        try Data("<h1>custom-404</h1>".utf8).write(to: root.appendingPathComponent("404.html"))

        let backend = Router {
            Route.get("/api/ping") { _, _, _ in
                ServerResponse(HTTPResponse(status: .ok), body: Array("backend-api".utf8))
            }
            Route.get("/docs/live/page") { _, _, _ in
                ServerResponse(HTTPResponse(status: .ok), body: Array("backend-doc".utf8))
            }
        }
        try await withServer(backend) { backendPort in
            let proxy = ReverseProxyResponder(
                upstream: ProxyUpstream(host: "127.0.0.1", port: backendPort)
            )
            let notFoundResponder = FileResponder(
                root: root.path,
                precompressed: true,
                notFoundFile: "404.html"
            )
            let edge = StaticOrProxyResponder(
                staticFiles: FileResponder(root: root.path, precompressed: true),
                proxy: proxy,
                alwaysProxyPrefixes: ["/api", "/healthz"],
                fallbackProxyPrefixes: ["/docs"],
                notFoundPage: notFoundResponder
            )
            try await withServer(edge) { edgePort in
                let client = HTTPClient()
                defer { Task { await client.shutdown() } }

                let home = try await client.get("http://127.0.0.1:\(edgePort)/")
                #expect(home.status == .ok)
                #expect(String(bytes: home.body, encoding: .utf8) == "<h1>static-home</h1>")

                let cached = try await client.get("http://127.0.0.1:\(edgePort)/docs/cached/")
                #expect(cached.status == .ok)
                #expect(String(bytes: cached.body, encoding: .utf8) == "<h1>static-doc</h1>")

                let api = try await client.get("http://127.0.0.1:\(edgePort)/api/ping")
                #expect(api.status == .ok)
                #expect(String(bytes: api.body, encoding: .utf8) == "backend-api")

                let missDoc = try await client.get("http://127.0.0.1:\(edgePort)/docs/live/page")
                #expect(missDoc.status == .ok)
                #expect(String(bytes: missDoc.body, encoding: .utf8) == "backend-doc")

                let missing = try await client.get("http://127.0.0.1:\(edgePort)/does-not-exist")
                #expect(missing.status == .notFound)
                #expect(String(bytes: missing.body, encoding: .utf8) == "<h1>custom-404</h1>")
            }
        }
    }

    @Test("active health probe removes unhealthy backend from rotation and restores it on recovery")
    func activeHealthProbeFailoverAndRecovery() async throws {
        let healthyFlag = Mutex(false)
        let backendA = Router {
            Route.get("/healthz") { _, _, _ in
                let ok = healthyFlag.withLock(\.self)
                return ServerResponse(HTTPResponse(status: ok ? .ok : .serviceUnavailable))
            }
            Route.get("/who") { _, _, _ in
                ServerResponse(HTTPResponse(status: .ok), body: Array("A".utf8))
            }
        }
        let backendB = Router {
            Route.get("/healthz") { _, _, _ in
                ServerResponse(HTTPResponse(status: .ok))
            }
            Route.get("/who") { _, _, _ in
                ServerResponse(HTTPResponse(status: .ok), body: Array("B".utf8))
            }
        }

        try await withServer(backendA) { portA in
            try await withServer(backendB) { portB in
                let proxy = ReverseProxyResponder(
                    upstreams: [
                        ProxyUpstream(host: "127.0.0.1", port: portA),
                        ProxyUpstream(host: "127.0.0.1", port: portB)
                    ],
                    balancing: .roundRobin
                )
                let check = ActiveHealthCheck(
                    path: "/healthz",
                    interval: .seconds(1),
                    timeout: .seconds(2)
                )
                await proxy.probeHealthOnce(check)

                try await withServer(proxy) { edgePort in
                    let client = HTTPClient()
                    defer { Task { await client.shutdown() } }

                    var hits: [String] = []
                    for _ in 0 ..< 4 {
                        let resp = try await client.get("http://127.0.0.1:\(edgePort)/who")
                        hits.append(String(bytes: resp.body, encoding: .utf8) ?? "")
                    }
                    #expect(hits == ["B", "B", "B", "B"])

                    healthyFlag.withLock { $0 = true }
                    await proxy.probeHealthOnce(check)
                    var recovered: Set<String> = []
                    for _ in 0 ..< 4 {
                        let resp = try await client.get("http://127.0.0.1:\(edgePort)/who")
                        recovered.insert(String(bytes: resp.body, encoding: .utf8) ?? "")
                    }
                    #expect(recovered == ["A", "B"])
                }
            }
        }
    }

    @Test("preserveIncoming Host connects to upstream socket while forwarding original Host header")
    func preserveIncomingHostConnectsToUpstream() async throws {
        let backend = Router {
            Route.get("/echo-host") { req, _, _ in
                let host = req.effectiveAuthority ?? ""
                return ServerResponse(HTTPResponse(status: .ok), body: Array(host.utf8))
            }
        }
        try await withServer(backend) { backendPort in
            let proxy = ReverseProxyResponder(
                upstream: ProxyUpstream(host: "127.0.0.1", port: backendPort),
                hostPolicy: .preserveIncoming
            )
            try await withServer(proxy) { edgePort in
                let client = HTTPClient()
                defer { Task { await client.shutdown() } }

                var fields = HTTPFields()
                _ = fields.setValue("docs.example.test", for: .host)
                let req = HTTPRequest(
                    method: .get,
                    scheme: "http",
                    authority: "127.0.0.1:\(edgePort)",
                    path: "/echo-host",
                    headerFields: fields
                )
                let resp = try await client.withResponse(req, body: .empty) { streaming in
                    let bytes = try await streaming.collect()
                    return (streaming.status, String(bytes: bytes, encoding: .utf8) ?? "")
                }
                #expect(resp.0 == .ok)
                #expect(resp.1 == "docs.example.test")
            }
        }
    }

    @Test("pathRoutes route /mcp and exact /; acceptRoutes negotiate text/markdown with Vary")
    func pathAndAcceptRoutes() async throws {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent(
            "ah-agent-routes-\(UUID().uuidString)"
        )
        let docsDir = root.appendingPathComponent("docs/swiftui")
        try fm.createDirectory(at: docsDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: root) }
        try Data("<h1>static-home</h1>".utf8).write(to: root.appendingPathComponent("index.html"))
        try Data("<h1>static-doc</h1>".utf8).write(to: docsDir.appendingPathComponent("index.html"))

        let mcpBackend = Router {
            Route.post("/mcp") { _, _, _ in
                ServerResponse(HTTPResponse(status: .ok), body: Array("mcp-ok".utf8))
            }
        }
        let agentBackend = Router {
            Route.get("/") { _, _, _ in
                ServerResponse(HTTPResponse(status: .ok), body: Array("swift-home".utf8))
            }
            Route.get("/.well-known/ai-catalog.json") { _, _, _ in
                ServerResponse(HTTPResponse(status: .ok), body: Array("ard-ok".utf8))
            }
            Route.get("/docs/swiftui/") { _, _, _ in
                var hdrs = HTTPFields()
                _ = hdrs.setValue("text/markdown; charset=utf-8", for: .contentType)
                _ = hdrs.setValue("Accept", for: .vary)
                return ServerResponse(
                    HTTPResponse(status: .ok, headerFields: hdrs),
                    body: Array("# SwiftUI".utf8)
                )
            }
        }
        try await withServer(mcpBackend) { mcpPort in
            try await withServer(agentBackend) { agentPort in
                try await verifyAgentRoutes(root: root, mcpPort: mcpPort, agentPort: agentPort)
            }
        }
    }

    private func verifyAgentRoutes(root: URL, mcpPort: UInt16, agentPort: UInt16) async throws {
        let primaryProxy = ReverseProxyResponder(
            upstream: ProxyUpstream(host: "127.0.0.1", port: agentPort)
        )
        let mcpProxy = ReverseProxyResponder(
            upstream: ProxyUpstream(host: "127.0.0.1", port: mcpPort)
        )
        let edge = StaticOrProxyResponder(
            staticFiles: FileResponder(root: root.path, precompressed: true),
            proxy: primaryProxy,
            pathRoutes: [
                .init(prefix: "/mcp", proxy: mcpProxy),
                .init(prefix: "/.well-known", proxy: primaryProxy),
                .init(prefix: "/", exact: true, proxy: primaryProxy)
            ],
            acceptRoutes: [
                .init(
                    mediaType: "text/markdown",
                    excludedPrefixes: ["/assets", "/api"],
                    proxy: primaryProxy
                )
            ],
            fallbackProxyPrefixes: ["/docs"]
        )
        try await withServer(edge) { edgePort in
            let client = HTTPClient()
            defer { Task { await client.shutdown() } }

            let exactHome = try await client.get("http://127.0.0.1:\(edgePort)/")
            #expect(String(bytes: exactHome.body, encoding: .utf8) == "swift-home")

            let ard = try await client.get(
                "http://127.0.0.1:\(edgePort)/.well-known/ai-catalog.json"
            )
            #expect(String(bytes: ard.body, encoding: .utf8) == "ard-ok")

            let mcpReq = HTTPRequest(
                method: .post,
                scheme: "http",
                authority: "127.0.0.1:\(edgePort)",
                path: "/mcp"
            )
            let mcpResp = try await client.withResponse(mcpReq, body: .bytes(Array("{}".utf8))) {
                streaming in
                let text = String(bytes: try await streaming.collect(), encoding: .utf8) ?? ""
                return (streaming.status, text)
            }
            #expect(mcpResp.0 == .ok && mcpResp.1 == "mcp-ok")

            let staticDoc = try await client.get("http://127.0.0.1:\(edgePort)/docs/swiftui/")
            #expect(String(bytes: staticDoc.body, encoding: .utf8) == "<h1>static-doc</h1>")
            #expect(staticDoc.headerFields[.vary]?.lowercased().contains("accept") == true)

            var mdHeaders = HTTPFields()
            _ = mdHeaders.setValue("text/markdown", for: .accept)
            let mdReq = HTTPRequest(
                method: .get,
                scheme: "http",
                authority: "127.0.0.1:\(edgePort)",
                path: "/docs/swiftui/",
                headerFields: mdHeaders
            )
            let mdResp = try await client.withResponse(mdReq, body: .empty) { streaming in
                let text = String(bytes: try await streaming.collect(), encoding: .utf8) ?? ""
                return (streaming.status, streaming.headerFields[.contentType], text)
            }
            #expect(mdResp.0 == .ok && mdResp.2 == "# SwiftUI")
            #expect(mdResp.1?.contains("text/markdown") == true)
        }
    }

    private func withServer(
        _ responder: any HTTPResponder,
        body: (UInt16) async throws -> Void
    ) async throws {
        let transport = try TransportFactory.make(
            TransportConfiguration(host: "127.0.0.1", port: 0, backbone: .recommended)
        )
        let server = HTTPServer(transport: transport, responder: responder)
        let task = Task { try? await server.run() }
        defer { task.cancel() }
        var port: UInt16 = 0
        for _ in 0 ..< 200 {
            let bound = transport.boundPort
            if bound != 0 {
                port = bound
                break
            }
            try await Task.sleep(for: .milliseconds(5))
        }
        try #require(port != 0)
        try await body(port)
    }
}
