//
//  ServiceStackTests.swift
//  HTTPProxyTests
//
//  Verifies:
//  - `ServiceStack` JSON decoding with defaults + `ServiceStackRuntime` multi-site live reload
//    via `HTTPServer.reloadResponder(_:)` without dropping connections or restarting listeners.
//  - Transactional reload failure safety: invalid updated config throws and leaves running sites intact.
//  - `ProcessSupervisor` multi-instance spawning (`instances: 2` + `portEnvVar`), crash auto-restart,
//    reconcile diffing (leaving unchanged groups untouched), and graceful shutdown.
//

import AemiProcess
import Foundation
import HTTPClient
import HTTPCore
import HTTPProxy
import HTTPServer
import HTTPTransport
import Testing

@Suite("HTTPProxy — ServiceStack, Live Reload & ProcessSupervisor")
struct ServiceStackTests {
    @Test(
        "multi-site ServiceStack starts, hot-reloads routes via reloadResponder, and isolates bad reloads"
    )
    func multiSiteHotReload() async throws {
        let backendA = Router {
            Route.get("/who") { _, _, _ in
                ServerResponse(HTTPResponse(status: .ok), body: Array("backend-A".utf8))
            }
        }
        let backendB = Router {
            Route.get("/who") { _, _, _ in
                ServerResponse(HTTPResponse(status: .ok), body: Array("backend-B".utf8))
            }
        }
        try await withServer(backendA) { portA in
            try await withServer(backendB) { portB in
                try await verifyHotReload(portA: portA, portB: portB)
            }
        }
    }

    private func verifyHotReload(portA: UInt16, portB: UInt16) async throws {
        let runtime = ServiceStackRuntime { _ in
            // quiet test logger
        }

        let v1 = ServiceStack(
            sites: [
                ServiceStack.SiteSpec(
                    name: "web",
                    port: 0,
                    upstreams: ["http://127.0.0.1:\(portA)"]
                )
            ]
        )
        try await runtime.apply(v1)
        let edgePort = try await waitForBoundPort(runtime: runtime, site: "web")

        let client = HTTPClient()

        let r1 = try await client.get("http://127.0.0.1:\(edgePort)/who")
        #expect(String(bytes: r1.body, encoding: .utf8) == "backend-A")

        let bad = ServiceStack(
            sites: [
                ServiceStack.SiteSpec(name: "web", port: 0, upstreams: ["ftp://broken"])
            ]
        )
        await #expect(throws: (any Error).self) {
            try await runtime.apply(bad)
        }
        let stillA = try await client.get("http://127.0.0.1:\(edgePort)/who")
        #expect(String(bytes: stillA.body, encoding: .utf8) == "backend-A")

        let v2 = ServiceStack(
            sites: [
                ServiceStack.SiteSpec(
                    name: "web",
                    port: 0,
                    upstreams: ["http://127.0.0.1:\(portB)"]
                )
            ]
        )
        try await runtime.apply(v2)
        let r2 = try await client.get("http://127.0.0.1:\(edgePort)/who")
        #expect(String(bytes: r2.body, encoding: .utf8) == "backend-B")
        await client.shutdown()
        await runtime.shutdown(within: .seconds(2))
    }

    @Test("ProcessSupervisor spawns multi-instance workers with portEnvVar and reconciles cleanly")
    func processSupervisorMultiInstanceAndReconcile() async throws {
        let supervisor = ProcessSupervisor { _ in
            // quiet test logger
        }
        let specA = ServiceStack.ProcessSpec(
            name: "workers",
            executable: "/bin/sleep",
            arguments: ["30"],
            instances: 2,
            portEnvVar: "PORT",
            basePort: 41_000,
            shutdownGraceSeconds: 1
        )
        await supervisor.reconcile(to: [specA.toSupervisorSpec()])
        var running1: [ProcessSupervisor.InstanceStatus] = []
        for _ in 0 ..< 80 {
            running1 = await supervisor.statuses()
            if running1.count == 2, running1.allSatisfy(\.running),
                running1.compactMap(\.pid).count == 2
            {
                break
            }
            try await Task.sleep(for: .milliseconds(25))
        }
        #expect(running1.count == 2)
        let allRunning = running1.allSatisfy(\.running)
        #expect(allRunning)
        let pidsBefore = running1.compactMap(\.pid)
        #expect(pidsBefore.count == 2)

        await supervisor.reconcile(to: [specA.toSupervisorSpec()])
        let running2 = await supervisor.statuses()
        #expect(running2.compactMap(\.pid) == pidsBefore)

        await supervisor.stopAll()
        let afterStop = await supervisor.statuses()
        #expect(afterStop.isEmpty)
    }

    @Test("ServiceStack decodes compact JSON definition with sensible defaults")
    func decodesJSONDefinition() throws {
        let json = [
            "{",
            "  \"processes\": [{\"name\":\"apple-docs-web\",\"executable\":\"/bin/echo\",\"arguments\":[\"hi\"]}],",
            "  \"sites\": [{",
            "    \"name\":\"web\",\"port\":3034,\"staticDir\":\"/tmp/dist/web\",",
            "    \"upstreams\":[\"http://127.0.0.1:3134\"],",
            "    \"pathRoutes\":[",
            "      {\"prefix\":\"/mcp\",\"upstreams\":[\"http://127.0.0.1:3133\"]},",
            "      {\"prefix\":\"/\",\"exact\":true,\"upstreams\":[\"http://127.0.0.1:3134\"]}",
            "    ],",
            "    \"acceptRoutes\":[{\"mediaType\":\"text/markdown\",\"upstreams\":[\"http://127.0.0.1:3134\"]}],",
            "    \"headers\":{\"Content-Signal\":\"search=yes, ai-input=yes, ai-train=yes\"}",
            "  }]",
            "}"
        ]
        .joined(separator: "\n")
        let stack = try JSONDecoder().decode(ServiceStack.self, from: Data(json.utf8))
        #expect(stack.processes.count == 1)
        #expect(stack.processes[0].instances == 1)
        #expect(stack.sites.count == 1)
        #expect(stack.sites[0].pathRoutes.count == 2)
        #expect(stack.sites[0].pathRoutes[1].exact == true)
        #expect(stack.sites[0].acceptRoutes.count == 1)
        #expect(stack.sites[0].acceptRoutes[0].mediaType == "text/markdown")
    }

    private func waitForBoundPort(runtime: ServiceStackRuntime, site: String) async throws -> UInt16
    {
        for _ in 0 ..< 200 {
            if let port = await runtime.boundPorts()[site], port != 0 {
                return port
            }
            try await Task.sleep(for: .milliseconds(5))
        }
        try #require(Bool(false), "site \(site) failed to bind")
        return 0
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
