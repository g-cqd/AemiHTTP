//
//  SharedDeadlineWatchdogTests.swift
//  HTTPServerTests
//
//  TDD verification for Strategy 2: sharded server-level DeadlineWheels replace the per-connection
//  DeadlineWheel + nested watchdog TaskGroups. Each connection registers a handle in a shared wheel
//  shard (so N idle connections hold 0 per-connection watchdog tasks instead of 3+ tasks and 2
//  TaskGroups each), while preserving exact deadline enforcement, write-deadline reaping,
//  cancellation semantics, and clean release on exit.
//

import HTTPConcurrency
import HTTPCore
import HTTPTestSupport
import HTTPTransport
import Testing

@testable import HTTPServer

@Suite("Shared sharded deadline watchdog — connection scaling")
struct SharedDeadlineWatchdogTests {
    @Test(
        "many idle connections share a bounded number of wheel shards and each is reaped on time",
        .timeLimit(TestLivenessBudget.timeLimit(minutes: 1)))
    func manyIdleConnectionsReapedBySharedWatchdog() async {
        let clock = TestClock()
        let limits = HTTPLimits(
            keepAliveTimeout: .milliseconds(250),
            maxConnectionsPerClient: 128,
            maxConnections: 128
        )
        let responder = ClosureResponder { _, _, _ in ServerResponse(HTTPResponse(status: .ok)) }
        let connectionCount = 64
        let connections = (1 ... connectionCount)
            .map {
                HangingConnection(id: TransportConnectionID(UInt64($0)))
            }
        let server = HTTPServer(
            transport: FakeTransport(connections: connections),
            responder: responder,
            limits: limits,
            clock: clock
        )

        #expect(server.deadlineWheelShardCount > 0)
        #expect(server.deadlineWheelShardCount < connectionCount)

        await withTaskGroup(of: Void.self) { group in
            group.addTask { try? await server.run() }
            group.addTask {
                while !Task.isCancelled {
                    try? await clock.waitForSleepers(atLeast: 1)
                    clock.advance(by: .milliseconds(100))
                }
            }
            await group.next()  // server.run() finishes once every connection is reaped
            group.cancelAll()
        }

        for connection in connections {
            #expect(await connection.isClosed())
        }
    }

    @Test(
        "stalled receive via direct serve() is still reaped without run() starting background shards",
        .timeLimit(TestLivenessBudget.timeLimit(minutes: 1)))
    func directServeStillReapsStalledConnection() async {
        let clock = TestClock()
        let limits = HTTPLimits(keepAliveTimeout: .milliseconds(200))
        let responder = ClosureResponder { _, _, _ in ServerResponse(HTTPResponse(status: .ok)) }
        let connection = HangingConnection(id: TransportConnectionID(1))
        let server = HTTPServer(
            transport: FakeTransport(),
            responder: responder,
            limits: limits,
            clock: clock
        )

        await withTaskGroup(of: Void.self) { group in
            group.addTask { await server.serve(connection) }
            group.addTask {
                while !Task.isCancelled {
                    try? await clock.waitForSleepers(atLeast: 1)
                    clock.advance(by: .milliseconds(100))
                }
            }
            await group.next()
            group.cancelAll()
        }
        #expect(await connection.isClosed())
    }

    @Test(
        "a slow-reading peer's stalled write is reaped by the shared watchdog",
        .timeLimit(TestLivenessBudget.timeLimit(minutes: 1)))
    func sharedWatchdogReapsStalledWrite() async {
        let clock = TestClock()
        let limits = HTTPLimits(idleTimeout: .milliseconds(300))
        let responder = ClosureResponder { _, _, _ in
            ServerResponse(HTTPResponse(status: .ok), body: Array("payload".utf8))
        }
        let connection = SlowReaderConnection(
            request: Array("GET / HTTP/1.1\r\nHost: x\r\n\r\n".utf8)
        )
        let server = HTTPServer(
            transport: FakeTransport(connections: [connection]),
            responder: responder,
            limits: limits,
            clock: clock
        )

        await withTaskGroup(of: Void.self) { group in
            group.addTask { try? await server.run() }
            group.addTask {
                while !Task.isCancelled {
                    try? await clock.waitForSleepers(atLeast: 1)
                    clock.advance(by: .milliseconds(150))
                }
            }
            await group.next()
            group.cancelAll()
        }
        #expect(await connection.isClosed())
    }

    @Test("closing a connection releases its deadline handle cleanly from the shared wheel")
    func completedConnectionReleasesHandle() async {
        let clock = TestClock()
        let responder = ClosureResponder { _, _, _ in ServerResponse(HTTPResponse(status: .ok)) }
        let connection = FakeConnection(
            id: TransportConnectionID(42),
            inbound: Array("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".utf8)
        )
        let server = HTTPServer(
            transport: FakeTransport(connections: [connection]),
            responder: responder,
            clock: clock
        )
        try? await server.run()
        #expect(server.deadlineWheelsAreEmpty)
    }
}
