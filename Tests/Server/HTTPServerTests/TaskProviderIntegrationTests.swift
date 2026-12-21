//
//  TaskProviderIntegrationTests.swift
//  HTTPServerTests
//
//  TDD verification that `HTTPServer` routes its unstructured background tasks (shared deadline
//  watchdogs, HTTP/2 stream tasks, etc.) through the injected `AemiRuntime.TaskProvider` seam
//  instead of raw `Task { }`, so tests can observe and deterministically settle them with
//  `AemiTestKit.TaskProviderSpy`.
//

import AemiKernel
import HTTPConcurrency
import HTTPCore
import HTTPTestSupport
import HTTPTransport
import Synchronization
import Testing

@testable import HTTPServer

@Suite("HTTPServer — AemiRuntime.TaskProvider seam")
struct TaskProviderIntegrationTests {
    @Test(
        "HTTPServer.run spawns its shared deadline watchdogs through the injected TaskProvider",
        .timeLimit(TestLivenessBudget.timeLimit(minutes: 1)))
    func runSpawnsWatchdogsViaTaskProvider() async throws {
        let spy = TaskProviderSpy(label: "HTTPServer.run")
        let connection = FakeConnection(
            id: TransportConnectionID(1),
            inbound: Array("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".utf8)
        )
        let server = HTTPServer(
            transport: FakeTransport(connections: [connection]),
            responder: ClosureResponder { _, _, _ in ServerResponse(HTTPResponse(status: .ok)) },
            taskProvider: spy
        )

        try await server.run()
        // Shared watchdog loops are spawned via `taskProvider` with `.observation` role and
        // cancelled on `run()` exit, while the in-memory fake connection's serve task runs as
        // `.work`, so both settle cleanly via `TaskProviderSpy`.
        try await spy.waitForAllTasks()
        try await spy.waitForObservationsToFinish()
        #expect(spy.spawnedCount >= 1)
        #expect(spy.observationCount == 0)
    }

    @Test(
        "TransportFactory threads an injected TaskProvider into POSIXKqueueTransport",
        .timeLimit(TestLivenessBudget.timeLimit(minutes: 1)))
    func transportFactoryInjectsTaskProvider() async throws {
        let spy = TaskProviderSpy(label: "TransportFactory")
        #if canImport(Darwin)
            let backbone = TransportBackbone.posixKqueue
        #else
            let backbone = TransportBackbone.posixEpoll
        #endif
        let transport = try TransportFactory.make(
            TransportConfiguration(
                host: "127.0.0.1", port: 0, backbone: backbone, eventLoopCount: 1
            ),
            taskProvider: spy
        )
        let stream = try await transport.start()
        // Dropping the stream triggers `continuation.onTermination` which schedules `shutdown()`
        // through the injected `TaskProvider` rather than an untracked `LiveTaskProvider()`.
        _ = stream
        await transport.shutdown()
        try await spy.waitForAllTasks()
    }

    @Test("CacheMiddleware routes stale-while-revalidate refreshes through injected TaskProvider")
    func cacheMiddlewareInjectsTaskProvider() async throws {
        let spy = TaskProviderSpy(label: "CacheMiddleware")
        let clock = Lock<Int>(1_000)
        let cache = CacheMiddleware(now: { clock.withLock(\.self) }, taskProvider: spy)
        let hits = Atomic<Int>(0)
        let responder = ClosureResponder { _, _, _ in
            let n = hits.add(1, ordering: .relaxed).newValue
            var fields = HTTPFields()
            _ = fields.append("max-age=1, stale-while-revalidate=60", for: .cacheControl)
            return ServerResponse(
                HTTPResponse(status: .ok, headerFields: fields),
                body: Array("v\(n)".utf8)
            )
        }
        let app = responder.layered(with: cache)
        let req = HTTPRequest(method: .get, path: "/cached")

        let first = await app.respond(to: req, body: .collected([]), context: RequestContext())
        #expect(String(decoding: first.body, as: Unicode.UTF8.self) == "v1")
        #expect(spy.spawnedCount == 0)

        // Advance clock into the stale-while-revalidate window: serves stale immediately and
        // spawns background revalidation through `spy`.
        clock.withLock { $0 += 5 }
        let stale = await app.respond(to: req, body: .collected([]), context: RequestContext())
        #expect(String(decoding: stale.body, as: Unicode.UTF8.self) == "v1")
        try await spy.waitForAllTasks()
        #expect(spy.spawnedCount == 1)
        #expect(hits.load(ordering: .relaxed) == 2)
    }
}
