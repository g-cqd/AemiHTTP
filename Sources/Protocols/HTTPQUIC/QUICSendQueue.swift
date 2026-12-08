public import HTTPCore

//
//  QUICSendQueue.swift
//  HTTPQUIC
//
//  Stream data waiting to leave a QUIC connection. It leaves in the order it was written, only as far
//  as the congestion window (RFC 9002 §7), the peer's connection credit (MAX_DATA, RFC 9000 §4.1) and
//  each stream's credit (MAX_STREAM_DATA) allow; nothing is ever dropped. Writers are never blocked —
//  how much a writer can queue is bounded by the stream credit the peer grants, and the server's own
//  responders by the request that produced them.
//

/// Stream data queued for sending, released under congestion and flow control.
public struct QUICSendQueue: Sendable {
    /// One chunk ready to be sealed into a STREAM frame.
    public struct Chunk: Sendable, Equatable {
        /// The stream the data belongs to.
        public let stream: QUICStreamID
        /// The stream offset of the first octet.
        public let offset: UInt64
        /// The octets, at most ``QUICSendQueue/chunkSize``.
        public let data: [UInt8]
        /// Whether the stream ends after this chunk.
        public let fin: Bool
    }

    private struct Pending: Sendable {
        var bytes: [UInt8]
        var start: Int
        var fin: Bool
    }

    /// The largest STREAM payload per packet that keeps every datagram within a 1,280-byte path
    /// (RFC 9000 §14.1's minimum): 1,280 octets less IP, UDP, short-header and frame overhead.
    public static let defaultChunkSize = 1_150

    /// The largest payload per chunk, so every packet fits a 1,280-byte path.
    public let chunkSize: Int
    private var pending: [QUICStreamID: Pending] = [:]
    /// Streams in the order they first queued data; served round-robin from the front.
    private var order: [QUICStreamID] = []
    private var nextOffset: [QUICStreamID: UInt64] = [:]
    private var streamLimit: [QUICStreamID: UInt64] = [:]
    private var connectionLimit: UInt64 = 0
    private var connectionSent: UInt64 = 0

    /// Creates an empty queue whose chunks carry at most `chunkSize` octets.
    public init(chunkSize: Int) {
        self.chunkSize = chunkSize
    }

    /// Whether nothing waits to be sent.
    public var isEmpty: Bool { order.isEmpty }

    /// Streams that have data waiting only for their own credit (RFC 9000 §19.13, STREAM_DATA_BLOCKED).
    public var blockedStreams: [QUICStreamID] {
        order.filter { sid in
            guard let item = pending[sid], item.start < item.bytes.count else {
                return false
            }
            return (nextOffset[sid] ?? 0) >= (streamLimit[sid] ?? 0)
        }
    }

    /// Whether data waits only for connection credit (RFC 9000 §19.12, DATA_BLOCKED).
    public var isConnectionBlocked: Bool {
        !order.isEmpty && connectionSent >= connectionLimit
    }

    /// Records the peer's connection credit: an initial `initial_max_data` or a MAX_DATA frame.
    public mutating func peerGranted(connection limit: UInt64) {
        connectionLimit = max(connectionLimit, limit)
    }

    /// Records the peer's credit for `stream`: an initial limit or a MAX_STREAM_DATA frame.
    public mutating func peerGranted(stream: QUICStreamID, upTo limit: UInt64) {
        streamLimit[stream] = max(streamLimit[stream] ?? 0, limit)
    }

    /// Queues `bytes` for `stream`, with FIN after them when `fin`.
    public mutating func enqueue(_ bytes: [UInt8], on stream: QUICStreamID, fin: Bool) {
        if var item = pending[stream] {
            item.bytes += bytes
            item.fin = item.fin || fin
            pending[stream] = item
        }
        else {
            pending[stream] = Pending(bytes: bytes, start: 0, fin: fin)
            order.append(stream)
        }
    }

    /// Forgets everything queued for `stream`, as when it is reset (RFC 9000 §19.4).
    public mutating func drop(_ stream: QUICStreamID) {
        pending[stream] = nil
        order.removeAll { $0 == stream }
    }

    /// Takes the chunks that fit in `window` octets of congestion window and the peer's credit.
    ///
    /// Streams are served round-robin, one chunk each per turn, so one large response cannot starve
    /// the others.
    public mutating func take(window: Int) -> [Chunk] {
        var room = window
        var chunks: [Chunk] = []
        var stalled = 0
        while !order.isEmpty, stalled < order.count {
            let sid = order.removeFirst()
            guard let chunk = nextChunk(of: sid, room: room) else {
                order.append(sid)
                stalled += 1
                continue
            }
            stalled = 0
            chunks.append(chunk)
            room -= max(chunk.data.count, 1)
            if pending[sid] != nil { order.append(sid) }
            if room <= 0 { break }
        }
        return chunks
    }

    /// The next chunk of `sid` that fits `room` and the credits, consuming it; `nil` when none does.
    private mutating func nextChunk(of sid: QUICStreamID, room: Int) -> Chunk? {
        guard var item = pending[sid] else {
            return nil
        }
        let remaining = item.bytes.count - item.start
        let offset = nextOffset[sid] ?? 0
        if remaining == 0 {
            // A bare FIN carries no data and needs no credit.
            pending[sid] = nil
            return Chunk(stream: sid, offset: offset, data: [], fin: item.fin)
        }
        let streamRoom = (streamLimit[sid] ?? 0) &- min(offset, streamLimit[sid] ?? 0)
        let connectionRoom = connectionLimit &- min(connectionSent, connectionLimit)
        let size = min(remaining, chunkSize, room, Int(clamping: min(streamRoom, connectionRoom)))
        guard size > 0 else {
            return nil
        }
        let data = Array(item.bytes[item.start ..< item.start + size])
        item.start += size
        let last = item.start == item.bytes.count
        nextOffset[sid] = offset + UInt64(size)
        connectionSent += UInt64(size)
        if last {
            pending[sid] = nil
        }
        else {
            // Keep the unsent tail only, so a long stream's queue does not retain what has left.
            if item.start >= chunkSize * 64 {
                item.bytes.removeFirst(item.start)
                item.start = 0
            }
            pending[sid] = item
        }
        return Chunk(stream: sid, offset: offset, data: data, fin: last && item.fin)
    }
}
