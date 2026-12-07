//
//  HTTPClientTaskProviderTests.swift
//  HTTPClientTests
//
//  TDD verification that `HTTPClient` / `HTTPConnectionPool` spawns background socket-close
//  tasks through an injected `AemiRuntime.TaskProvider` seam (deterministically settleable via
//  `TaskProviderSpy`).
//

import HTTPConcurrency
import HTTPCore
import HTTPTestSupport
import HTTPTransport
import Testing

@testable import HTTPClient
@testable import HTTPServer

@Suite("HTTPClient — AemiRuntime.TaskProvider seam", .realNetwork)
struct HTTPClientTaskProviderTests {
    @Test(
        "non-reusable connection close is dispatched through the injected TaskProvider",
        .timeLimit(TestLivenessBudget.timeLimit(minutes: 1)))
    func nonReusableCloseUsesTaskProvider() async throws {
        #if canImport(Darwin)
            let backbone = TransportBackbone.posixKqueue
        #else
            let backbone = TransportBackbone.posixEpoll
        #endif
        let transport = try TransportFactory.make(
            TransportConfiguration(
                host: "127.0.0.1",
                port: 0,
                backbone: backbone,
                eventLoopCount: 1
            )
        )
        let responder = ClosureResponder { _, _, _ in
            var fields = HTTPFields()
            _ = fields.append("close", for: .connection)
            return ServerResponse(
                HTTPResponse(status: .ok, headerFields: fields),
                body: Array("bye".utf8)
            )
        }
        let server = HTTPServer(transport: transport, responder: responder)
        let runTask = Task { try? await server.run() }
        var port: UInt16 = 0
        for _ in 0 ..< TestLivenessBudget.pollCount where port == 0 {
            port = transport.boundPort
            if port == 0 { try await Task.sleep(for: TestLivenessBudget.pollInterval) }
        }
        try #require(port != 0)
        defer {
            Task {
                await server.shutdown(within: .milliseconds(100))
                runTask.cancel()
            }
        }

        let spy = TaskProviderSpy(label: "HTTPClient")
        let client = HTTPClient(taskProvider: spy)
        defer { Task { await client.shutdown() } }

        let response = try await client.get("http://127.0.0.1:\(port)/")
        #expect(response.status == .ok)
        try await spy.waitForAllTasks()
        #expect(spy.spawnedCount >= 1)
        #expect(spy.liveCount == 0)
    }
}
