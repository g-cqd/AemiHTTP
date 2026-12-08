import HTTPCore
import HTTPQUIC
import Testing

/// What leaves a QUIC connection when: stream data waits for the congestion window (RFC 9002 §7)
/// and the peer's flow-control credit (RFC 9000 §4.1), in order, and nothing is dropped.
@Suite("QUIC send queue: congestion window and peer flow control gate stream data")
struct QUICSendQueueTests {
    private static let sid = QUICStreamID(0)

    /// Checks the sizes and stream offsets of `chunks`, in order.
    private static func expect(
        _ chunks: [QUICSendQueue.Chunk],
        sizes: [Int],
        offsets: [UInt64],
        sourceLocation: SourceLocation = #_sourceLocation
    ) {
        #expect(chunks.map(\.data.count) == sizes, sourceLocation: sourceLocation)
        #expect(chunks.map(\.offset) == offsets, sourceLocation: sourceLocation)
    }

    /// The sizes of the chunks `queue` releases into `window` octets.
    private static func sizes(_ queue: inout QUICSendQueue, window: Int = 100_000) -> [Int] {
        queue.take(window: window).map(\.data.count)
    }

    private static func queue(
        connectionCredit: UInt64 = 1 << 20,
        streamCredit: UInt64 = 1 << 20
    ) -> QUICSendQueue {
        var queue = QUICSendQueue(chunkSize: 1_000)
        queue.peerGranted(connection: connectionCredit)
        queue.peerGranted(stream: sid, upTo: streamCredit)
        return queue
    }

    @Test("Chunks leave in order up to the congestion window, then wait")
    func congestionWindowGates() {
        var queue = Self.queue()
        queue.enqueue(Array(repeating: 1, count: 3_500), on: Self.sid, fin: true)
        let sent = queue.take(window: 2_000)
        Self.expect(sent, sizes: [1_000, 1_000], offsets: [0, 1_000])
        #expect(sent.allSatisfy { !$0.fin })
        let rest = queue.take(window: 10_000)
        Self.expect(rest, sizes: [1_000, 500], offsets: [2_000, 3_000])
        #expect(rest.last?.fin == true)
        #expect(queue.isEmpty)
    }

    @Test("The peer's stream credit gates data; MAX_STREAM_DATA releases it")
    func streamCreditGates() {
        var queue = Self.queue(streamCredit: 1_500)
        queue.enqueue(Array(repeating: 1, count: 3_000), on: Self.sid, fin: false)
        let first = queue.take(window: 100_000)
        #expect(first.map(\.data.count) == [1_000, 500])
        #expect(queue.take(window: 100_000).isEmpty)
        #expect(queue.blockedStreams == [Self.sid])
        queue.peerGranted(stream: Self.sid, upTo: 3_000)
        #expect(Self.sizes(&queue, window: 100_000) == [1_000, 500])
    }

    @Test("The peer's connection credit gates all streams together; MAX_DATA releases it")
    func connectionCreditGates() {
        var queue = Self.queue(connectionCredit: 1_200)
        let other = QUICStreamID(4)
        queue.peerGranted(stream: other, upTo: 1 << 20)
        queue.enqueue(Array(repeating: 1, count: 1_000), on: Self.sid, fin: true)
        queue.enqueue(Array(repeating: 2, count: 1_000), on: other, fin: true)
        let sent = queue.take(window: 100_000)
        #expect(sent.map(\.data.count) == [1_000, 200])
        #expect(queue.isConnectionBlocked)
        queue.peerGranted(connection: 2_000)
        #expect(Self.sizes(&queue, window: 100_000) == [800])
    }

    @Test("A FIN with no data still leaves, and needs no credit")
    func bareFin() {
        var queue = Self.queue(connectionCredit: 0, streamCredit: 0)
        queue.enqueue([], on: Self.sid, fin: true)
        let sent = queue.take(window: 100_000)
        #expect(sent.count == 1)
        #expect(sent.first?.data.isEmpty == true)
        #expect(sent.first?.fin == true)
    }

    @Test("Credits only rise: a smaller grant than one already known changes nothing")
    func creditsAreMonotonic() {
        var queue = Self.queue(streamCredit: 2_000)
        queue.peerGranted(stream: Self.sid, upTo: 500)
        queue.enqueue(Array(repeating: 1, count: 2_000), on: Self.sid, fin: false)
        #expect(Self.sizes(&queue, window: 100_000) == [1_000, 1_000])
    }

    @Test("Dropping a stream (RESET_STREAM) discards what it had queued")
    func resetDiscards() {
        var queue = Self.queue()
        queue.enqueue(Array(repeating: 1, count: 5_000), on: Self.sid, fin: true)
        _ = queue.take(window: 1_000)
        queue.drop(Self.sid)
        #expect(queue.isEmpty)
        #expect(queue.take(window: 100_000).isEmpty)
    }
}
