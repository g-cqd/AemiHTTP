//
//  ConnectionRaceTests.swift
//  HTTPTransportTests
//
//  RFC 8305 §5: the next connection attempt starts when the previous one fails or after the
//  connection attempt delay, whichever comes first. The connector used to wait out the delay
//  (250 ms per rank) even when the attempt before had already been refused, so every connection to
//  `localhost` served on IPv4 only (Ollama, most development servers) paid 250 ms for the refused
//  `::1` attempt (measured 2026-12-07: 269 ms against 16 ms for URLSession).
//

import HTTPTestSupport
import Testing

@testable import HTTPTransport

#if canImport(Darwin)
    internal import Darwin
#elseif canImport(Glibc)
    internal import Glibc
#endif

@Suite("TCPClientConnector — RFC 8305 connection racing", .realNetwork)
struct ConnectionRaceTests {
    @Test(
        "a refused first address hands over at once instead of after the attempt delay",
        .timeLimit(TestLivenessBudget.timeLimit(minutes: 1)))
    func refusedAddressHandsOverAtOnce() async throws {
        let (listener, port) = try Self.listenOnIPv4Loopback()
        defer { close(listener) }
        let clock = ContinuousClock()
        let start = clock.now
        // `localhost` resolves to `::1` and `127.0.0.1`; nothing listens on `::1`, so the first
        // attempt is refused at once and the IPv4 one must follow without waiting 250 ms.
        let connection = try await TCPClientConnector.connect(host: "localhost", port: port)
        let elapsed = clock.now - start
        connection.cancel()
        #expect(elapsed < .milliseconds(200), "connecting took \(elapsed)")
    }

    private struct Refused: Error, Equatable {
        let rank: Int
    }

    @Test("a failed attempt starts the next one without waiting for the delay")
    func failureHandsOverWithoutTheDelay() async throws {
        let clock = TestClock()
        let winner = try await ConnectionRace.run(
            attempts: 3,
            delay: .milliseconds(250),
            clock: clock,
            attempt: { rank in
                guard rank == 2 else {
                    throw Refused(rank: rank)
                }
                return rank
            },
            discard: { _ in
                // Nothing to release: the attempts open nothing.
            }
        )
        #expect(winner == 2)
        #expect(clock.now == TestClock.Instant(), "no time passed")
    }

    @Test(
        "a stalled attempt hands over after the delay, and its late success is discarded",
        .timeLimit(TestLivenessBudget.timeLimit(minutes: 1)))
    func stallHandsOverAfterTheDelay() async throws {
        let clock = TestClock()
        let cancelled = AsyncEventProbe<Int>()
        let discarded = AsyncEventProbe<Int>()
        let race = Task {
            try await ConnectionRace.run(
                attempts: 2,
                delay: .milliseconds(250),
                clock: clock,
                attempt: { rank in
                    guard rank == 0 else {
                        return rank
                    }
                    // Stalls until the race cancels it, then succeeds anyway: a connect that
                    // completed in the instant before its cancellation landed.
                    await withTaskCancellationHandler {
                        _ = try? await cancelled.wait(forAtLeast: 1)
                    } onCancel: {
                        cancelled.record(rank)
                    }
                    return rank
                },
                discard: { discarded.record($0) }
            )
        }
        try await clock.waitForSleepers(atLeast: 1)
        clock.advance(by: .milliseconds(250))
        #expect(try await race.value == 1)
        #expect(try await discarded.wait(forAtLeast: 1) == [0])
    }

    @Test("when every attempt fails, the last failure is thrown")
    func everyFailureThrowsTheLast() async {
        await #expect(throws: Refused(rank: 1)) {
            try await ConnectionRace.run(
                attempts: 2,
                delay: .milliseconds(250),
                clock: TestClock(),
                attempt: { (rank: Int) -> Int in throw Refused(rank: rank) },
                discard: { _ in
                    // Nothing to release: the attempts open nothing.
                }
            )
        }
    }

    /// A listening TCP socket on `127.0.0.1` only, on a port the kernel picks.
    private static func listenOnIPv4Loopback() throws -> (descriptor: Int32, port: UInt16) {
        let descriptor = socket(AF_INET, BindContractSubject.streamSocketType, 0)
        guard descriptor >= 0 else {
            throw TransportError.bindFailed("socket() errno \(errno)")
        }
        var address = sockaddr_in()
        #if canImport(Darwin)
            address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        #endif
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        let length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let bound = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(descriptor, $0, length) == 0
            }
        }
        guard bound, listen(descriptor, 8) == 0 else {
            close(descriptor)
            throw TransportError.bindFailed("bind()/listen() errno \(errno)")
        }
        var assigned = sockaddr_in()
        var assignedLength = length
        _ = withUnsafeMutablePointer(to: &assigned) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(descriptor, $0, &assignedLength)
            }
        }
        return (descriptor, UInt16(bigEndian: assigned.sin_port))
    }
}
