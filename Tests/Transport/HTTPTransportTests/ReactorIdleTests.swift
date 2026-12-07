//
//  ReactorIdleTests.swift
//  HTTPTransportTests
//
//  An idle reactor used to wait with a 50 ms timeout, so each of the HTTP client's process-wide
//  loops (up to four) woke 20 times a second for the life of the process: about 80 wakeups a
//  second in any program that had made one request (measured 2026-12-07). Every way work reaches
//  a loop (an off-loop enqueue, a registration, a close, `stop()`) already triggers its wakeup
//  event, so an idle loop now blocks until one arrives.
//

import HTTPTestSupport
import Testing

@testable import HTTPTransport

#if canImport(Darwin)
    internal import Darwin
#elseif canImport(Glibc)
    internal import Glibc
#endif

@Suite("Reactor — an idle loop blocks instead of polling", .realNetwork)
struct ReactorIdleTests {
    @Test(
        "an idle loop does not turn until work arrives, and readiness still wakes it",
        .timeLimit(TestLivenessBudget.timeLimit(minutes: 1)))
    func idleLoopDoesNotPoll() async throws {
        let loop = try TCPClientConnector.Loop()
        loop.start()
        defer { loop.stop() }
        var ends: [Int32] = [-1, -1]
        #expect(pipe(&ends) == 0)
        defer {
            close(ends[0])
            close(ends[1])
        }

        try await Self.deliverOneByte(through: loop, ends: ends)
        let settled = loop.turns.value
        // A 50 ms poll turns about six times in this window; a blocked loop does not turn. One
        // turn is allowed for a wakeup the readiness round above may have left pending.
        try await Task.sleep(for: .milliseconds(300))
        let idleTurns = loop.turns.value - settled
        #expect(idleTurns <= 1, "an idle loop turned \(idleTurns) times in 300 ms")

        try await Self.deliverOneByte(through: loop, ends: ends)
        #expect(loop.turns.value > settled)
    }

    /// Arms readability on the pipe's read end, writes one byte, and waits for the loop to see it.
    private static func deliverOneByte(
        through loop: TCPClientConnector.Loop,
        ends: [Int32]
    ) async throws {
        let readable = AsyncEventProbe<Bool>()
        #expect(loop.waitReadable(ends[0]) { readable.record(true) })
        var byte: UInt8 = 0x2A
        #expect(write(ends[1], &byte, 1) == 1)
        _ = try await readable.wait(forAtLeast: 1, timeout: .seconds(10))
        #expect(read(ends[0], &byte, 1) == 1)
    }
}
