//
//  ServiceStackRoutingAndHostPolicyTests.swift
//  HTTPProxyTests
//
//  Gaps G5 + G6 tests:
//  - Path routes and Accept routes work without a `staticDir` (falling back to the primary
//    upstream for all methods including POST, with segment-boundary matching).
//  - Per-route `preserveHost` and explicit `host` override the site-wide `preserveHost` policy.
//

import Foundation
import HTTPClient
import HTTPCore
import HTTPProxy
import HTTPServer
import HTTPTestSupport
import HTTPTransport
import Testing

@Suite(
    "ServiceStack — routing without staticDir & per-route Host policy (G5/G6)", .realNetwork,
    .serialized)
struct ServiceStackRoutingAndHostPolicyTests {
    /// Starts a tiny cleartext backend returning `"<label>|<method>|<path>|<host>"`.
    private static func startEchoBackend(
        label: String
    ) async throws -> (port: UInt16, shutdown: @Sendable () async -> Void) {
        #if canImport(Darwin)
            let backbone: TransportBackbone = .posixKqueue
        #else
            let backbone: TransportBackbone = .posixEpoll
        #endif
        let transport = try TransportFactory.make(
            TransportConfiguration(host: "127.0.0.1", port: 0, backbone: backbone)
        )
        let server = HTTPServer(
            transport: transport,
            responder: ClosureResponder { request, _, _ in
                let host = request.headerFields[.host] ?? request.authority ?? ""
                let reply = "\(label)|\(request.method.rawValue)|\(request.path)|\(host)"
                return ServerResponse(HTTPResponse(status: .ok), body: Array(reply.utf8))
            }
        )
        let task = Task { try? await server.run() }
        var port: UInt16 = 0
        for _ in 0 ..< 200 {
            port = transport.boundPort
            if port != 0 { break }
            try await Task.sleep(for: .milliseconds(10))
        }
        try #require(port != 0)
        return (
            port,
            {
                await server.shutdown(within: .milliseconds(200))
                task.cancel()
            }
        )
    }

    @Test("Path routes work without staticDir and enforce distinct Host policies per route")
    func pathRoutesWithoutStaticDirAndPerRouteHostPolicy() async throws {
        let devServer = try await Self.startEchoBackend(label: "dev")
        let apiServer = try await Self.startEchoBackend(label: "api")
        let customServer = try await Self.startEchoBackend(label: "custom")
        defer {
            Task {
                await devServer.shutdown()
                await apiServer.shutdown()
                await customServer.shutdown()
            }
        }

        // Site has NO staticDir and preserveHost: false (so the default dev server receives its own
        // `127.0.0.1:<port>` Host), while `/api` preserves the incoming public Host and `/custom`
        // stamps a fixed Host.
        let json = """
            {
                "sites": [
                    {
                        "name": "mixed-proxy",
                        "host": "127.0.0.1",
                        "port": 0,
                        "preserveHost": false,
                        "upstreams": ["http://127.0.0.1:\(devServer.port)"],
                        "pathRoutes": [
                            {
                                "prefix": "/api",
                                "upstreams": ["http://127.0.0.1:\(apiServer.port)"],
                                "preserveHost": true
                            },
                            {
                                "prefix": "/custom",
                                "upstreams": ["http://127.0.0.1:\(customServer.port)"],
                                "host": "override.example.test"
                            }
                        ]
                    }
                ]
            }
            """
        let stack = try JSONDecoder().decode(ServiceStack.self, from: Data(json.utf8))
        let runtime = ServiceStackRuntime { _ in
            // Quiet during tests.
        }
        try await runtime.apply(stack)
        defer { Task { await runtime.shutdown(within: .milliseconds(300)) } }

        var proxyPort: UInt16 = 0
        for _ in 0 ..< 200 {
            proxyPort = await runtime.boundPorts()["mixed-proxy"] ?? 0
            if proxyPort != 0 { break }
            try await Task.sleep(for: .milliseconds(10))
        }
        try #require(proxyPort != 0)

        var clientConfig = HTTPClientConfiguration()
        clientConfig.resolveOverrides = ["app.example.test:\(proxyPort)": "127.0.0.1"]
        let client = HTTPClient(configuration: clientConfig)
        defer { Task { await client.shutdown() } }

        // 1. Default route -> dev server with rewritten Host (`127.0.0.1:<devPort>`).
        let devResp = try await client.get("http://app.example.test:\(proxyPort)/index.html")
        #expect(devResp.status == .ok)
        #expect(
            String(bytes: devResp.body, encoding: .utf8)
                == "dev|GET|/index.html|127.0.0.1:\(devServer.port)"
        )

        // 2. `/api` route (including POST!) -> api server with preserved incoming Host.
        let apiPost = HTTPRequest(
            method: .post,
            scheme: "http",
            authority: "app.example.test:\(proxyPort)",
            path: "/api/items"
        )
        let apiResp = try await client.execute(apiPost, body: Array("payload".utf8))
        #expect(apiResp.status == .ok)
        #expect(
            String(bytes: apiResp.body, encoding: .utf8)
                == "api|POST|/api/items|app.example.test:\(proxyPort)"
        )

        // 3. Segment boundary: `/api-v2` does NOT match `/api`, falls through to dev server.
        let boundaryResp = try await client.get("http://app.example.test:\(proxyPort)/api-v2")
        #expect(boundaryResp.status == .ok)
        #expect(
            String(bytes: boundaryResp.body, encoding: .utf8)
                == "dev|GET|/api-v2|127.0.0.1:\(devServer.port)"
        )

        // 4. `/custom` route -> custom server with explicit fixed Host.
        let customResp = try await client.get("http://app.example.test:\(proxyPort)/custom/info")
        #expect(customResp.status == .ok)
        #expect(
            String(bytes: customResp.body, encoding: .utf8)
                == "custom|GET|/custom/info|override.example.test"
        )
    }
}
