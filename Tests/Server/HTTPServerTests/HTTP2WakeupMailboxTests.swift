//
//  HTTP2WakeupMailboxTests.swift
//  HTTPServerTests
//
//  TDD verification for Strategy 3: HTTP2WakeupMailbox drains all queued wakeups in one batch
//  so the HTTP/2 consumer coalesces multiple completed multiplexed responses into a single
//  `connection.send` write syscall, while preserving zero-delay flush for a single wakeup.
//

import HTTP2
import HTTPCore
import HTTPTestSupport
import HTTPTransport
import Testing

@testable import HTTPServer

@Suite("HTTP/2 wakeup mailbox — batched flush coalescing")
struct HTTP2WakeupMailboxTests {
    @Test("drainBatch returns all currently queued wakeups in FIFO order and reuses storage")
    func drainBatchReturnsAllQueuedInOrder() async {
        let mailbox = HTTP2WakeupMailbox()
        mailbox.yield(.inboundReady)
        mailbox.yield(.sweepStalls)
        mailbox.yield(.localDeadlineLapsed)

        var batch: [HTTP2Wakeup] = []
        let hasMore = await mailbox.drainBatch(into: &batch)
        #expect(hasMore)
        #expect(batch.count == 3)
        let tags = batch.map { wakeup -> String in
            switch wakeup {
                case .inboundReady:
                    return "inboundReady"
                case .sweepStalls:
                    return "sweepStalls"
                case .localDeadlineLapsed:
                    return "localDeadlineLapsed"
                default:
                    return "other"
            }
        }
        #expect(tags == ["inboundReady", "sweepStalls", "localDeadlineLapsed"])

        mailbox.finish()
        let afterFinish = await mailbox.drainBatch(into: &batch)
        #expect(!afterFinish)
        #expect(batch.isEmpty)
    }

    @Test("drainBatch suspends when empty and wakes immediately when a producer yields")
    func drainBatchSuspendsUntilYield() async {
        let mailbox = HTTP2WakeupMailbox()
        let consumer = Task { () -> Int in
            var batch: [HTTP2Wakeup] = []
            guard await mailbox.drainBatch(into: &batch) else {
                return 0
            }
            return batch.count
        }
        await Task.yield()
        mailbox.yield(.sweepStalls)
        let count = await consumer.value
        #expect(count == 1)
    }
}
