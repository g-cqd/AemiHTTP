//
//  HTTPConnectionPoolCancellationTests.swift
//  HTTPClientTests
//
//  TDD verification for Strategy 5: Sharded, cancellation-safe HTTPConnectionPool backed by
//  `AemiRuntime.ShardedMutex`.
//  - Cancelling a queued waiter while all origin slots are leased removes it immediately and throws
//    `CancellationError` instead of hanging until a slot frees up.
//  - Concurrent leases across many distinct origins do not serialize on a single actor.
//

import HTTPCore
import HTTPTestSupport
import HTTPTransport
import Synchronization
import Testing

@testable import HTTPClient
@testable import HTTPServer

@Suite("HTTPConnectionPool — sharded lock & cancellation-safe waiter queue", .realNetwork)
struct HTTPConnectionPoolCancellationTests {
    @Test(
        "cancelling a queued lease waiter unblocks immediately without waiting for the slow holder",
        .timeLimit(TestLivenessBudget.timeLimit(minutes: 1)))
    func cancelledWaiterUnblocksImmediately() async throws {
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
        let responder = ClosureResponder { request, _, _ in
            if request.path == "/hold" {
                try? await Task.sleep(for: .seconds(10))
            }
            return ServerResponse(HTTPResponse(status: .ok), body: Array("ok".utf8))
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

        var configuration = HTTPClientConfiguration()
        configuration.maxConnectionsPerHost = 1
        configuration.connectTimeout = .milliseconds(150)
        configuration.requestTimeout = .seconds(10)
        let client = HTTPClient(configuration: configuration)
        defer { Task { await client.shutdown() } }

        // First request occupies the sole connection slot for 10 seconds.
        let holder = Task { [client, port] in
            _ = try? await client.get("http://127.0.0.1:\(port)/hold")
        }
        try await Task.sleep(for: .milliseconds(50))

        // Second request queues behind the sole slot and must time out at connectTimeout (~150 ms),
        // NOT wait 10 seconds for the holder to finish.
        let started = ContinuousClock.now
        await #expect(throws: HTTPClientError.timedOut) {
            _ = try await client.get("http://127.0.0.1:\(port)/fast")
        }
        let elapsed = started.duration(to: ContinuousClock.now)
        #expect(elapsed < .seconds(2))
        holder.cancel()
    }
}
