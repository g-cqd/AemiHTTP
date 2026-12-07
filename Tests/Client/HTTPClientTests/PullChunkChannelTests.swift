//
//  PullChunkChannelTests.swift
//  HTTPClientTests
//
//  The HTTP/2 and HTTP/3 response-body channel: a reader parked waiting for the peer used to ignore
//  its task's cancellation and stay parked until more data came, so neither a cancelled consumer
//  nor a deadline could get it back.
//

import HTTPTestSupport
import Testing

@testable internal import HTTPClient

@Suite("PullChunkChannel — a parked reader honours cancellation")
struct PullChunkChannelTests {
    @Test(
        "cancelling a reader parked for the next chunk throws at once; the channel still delivers",
        .timeLimit(TestLivenessBudget.timeLimit(minutes: 1)))
    func parkedReaderLeavesOnCancel() async throws {
        let channel = PullChunkChannel()
        let reader = Task { try await channel.next() }
        while !channel.isParked {
            await Task.yield()
        }
        reader.cancel()
        await #expect(throws: CancellationError.self) {
            try await reader.value
        }
        channel.push(Array("later".utf8))
        #expect(try await channel.next() == Array("later".utf8))
    }

    @Test("a reader cancelled before it parks does not park")
    func cancelledReaderDoesNotPark() async throws {
        let channel = PullChunkChannel()
        let reader = Task {
            withUnsafeCurrentTask { $0?.cancel() }
            return try await channel.next()
        }
        await #expect(throws: CancellationError.self) {
            try await reader.value
        }
    }
}
