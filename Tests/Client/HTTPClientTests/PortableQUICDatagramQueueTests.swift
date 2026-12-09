import Testing

@testable import HTTPClient

@Suite("Portable QUIC Datagram Queue")
struct PortableQUICDatagramQueueTests {
    @Test(
        "Coalesces enqueued batches, chunks by maxBatchSize, drops oldest past bound, and finishes cleanly"
    )
    func queueCoalescesChunksAndBounds() async {
        let queue = PortableQUICDatagramQueue(maxBuffered: 4, maxBatchSize: 2)
        queue.enqueue([[1], [2]])
        queue.enqueue([[3], [4], [5]])  // exceeds maxBuffered=4 -> drops [1], keeps [2, 3, 4, 5]

        let first = await queue.nextBatch()
        #expect(first == [[2], [3]])

        let second = await queue.nextBatch()
        #expect(second == [[4], [5]])

        let waiter = Task { await queue.nextBatch() }
        await Task.yield()
        queue.finish()
        let eof = await waiter.value
        #expect(eof == nil)
    }
}
