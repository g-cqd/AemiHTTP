//
//  QUICStreamSupport.swift
//  HTTPQUIC
//
//  Shared ordered byte-stream reassembly and async ``QUICStream`` channel backing both portable
//  QUIC client and server connections.
//

public import HTTPCore
public import HTTPTransport
internal import Synchronization

/// Ordered reassembly buffer for QUIC `CRYPTO` or `STREAM` frames arriving out of order.
public struct QUICByteReassembler: Sendable {
    /// Maximum number of distinct out-of-order segments retained at once.
    public static let maxBufferedSegments = 256
    /// Maximum total buffered out-of-order payload bytes retained at once.
    public static let maxBufferedBytes = 2 * 1_024 * 1_024

    private var nextOffset: UInt64 = 0
    private var segments: [UInt64: [UInt8]] = [:]
    private var bufferedBytes = 0
    /// Final stream byte offset once a `FIN` frame has been observed.
    public private(set) var finOffset: UInt64?

    /// Creates an empty reassembler starting at offset `0`.
    public init() {}

    /// Inserts an out-of-order segment safely (overflow-checked, bounded against CWE-400 memory exhaustion).
    public mutating func insert(
        offset: UInt64,
        data: [UInt8],
        fin: Bool = false
    ) -> (bytes: [UInt8], fin: Bool) {
        let (end, overflow) = offset.addingReportingOverflow(UInt64(data.count))
        guard !overflow else { return ([], false) }
        if fin { finOffset = end }
        if !data.isEmpty, end > nextOffset {
            let storeOffset: UInt64
            let storeData: [UInt8]
            if offset < nextOffset {
                let trim = Int(nextOffset - offset)
                storeOffset = nextOffset
                storeData = Array(data.dropFirst(trim))
            }
            else {
                storeOffset = offset
                storeData = data
            }
            let existingCount = segments[storeOffset]?.count ?? 0
            if storeData.count > existingCount {
                let delta = storeData.count - existingCount
                let isNewKey = existingCount == 0
                if !isNewKey || segments.count < Self.maxBufferedSegments,
                    bufferedBytes + delta <= Self.maxBufferedBytes
                {
                    segments[storeOffset] = storeData
                    bufferedBytes += delta
                }
            }
        }
        var out: [UInt8] = []
        while let seg = segments.removeValue(forKey: nextOffset) {
            bufferedBytes = max(0, bufferedBytes - seg.count)
            out.append(contentsOf: seg)
            nextOffset &+= UInt64(seg.count)
            let stale = segments.keys.filter { $0 < nextOffset }
            for k in stale {
                if let s = segments.removeValue(forKey: k) {
                    bufferedBytes = max(0, bufferedBytes - s.count)
                    let (segEnd, segOverflow) = k.addingReportingOverflow(UInt64(s.count))
                    if !segOverflow, segEnd > nextOffset {
                        let trim = Int(nextOffset - k)
                        let tail = Array(s.dropFirst(trim))
                        let prev = segments[nextOffset]?.count ?? 0
                        if tail.count > prev {
                            segments[nextOffset] = tail
                            bufferedBytes += tail.count - prev
                        }
                    }
                }
            }
        }
        let reachedFin = finOffset.map { nextOffset >= $0 } ?? false
        return (out, reachedFin)
    }
}

/// Strictly-Sendable ``QUICStream`` channel used by portable QUIC client and server connections.
public final class PortableQUICStream: QUICStream, @unchecked Sendable {
    /// QUIC stream identifier.
    public let id: QUICStreamID
    /// Stream directionality (bidirectional or unidirectional).
    public let direction: QUICStreamDirection
    private let sendHandler: @Sendable (QUICStreamID, [UInt8], Bool) throws -> Void
    private let resetHandler: @Sendable (QUICStreamID, UInt64) -> Void

    private struct RecvState {
        var queue: [(bytes: [UInt8], fin: Bool)] = []
        var waiter: CheckedContinuation<(bytes: [UInt8], fin: Bool)?, any Error>?
        var closed = false
        var error: (any Error)?
    }

    private let recv = Mutex(RecvState())

    /// Creates a stream channel backed by `send` and `reset` callbacks.
    public init(
        id: QUICStreamID,
        direction: QUICStreamDirection,
        send: @escaping @Sendable (QUICStreamID, [UInt8], Bool) throws -> Void,
        reset: @escaping @Sendable (QUICStreamID, UInt64) -> Void
    ) {
        self.id = id
        self.direction = direction
        self.sendHandler = send
        self.resetHandler = reset
    }

    /// Enqueues received bytes and optional `FIN` for consumers calling ``receive()``.
    public func deliver(_ bytes: [UInt8], fin: Bool) {
        guard !bytes.isEmpty || fin else { return }
        let waiter: CheckedContinuation<(bytes: [UInt8], fin: Bool)?, any Error>? = recv.withLock {
            st in
            guard !st.closed else { return nil }
            if fin { st.closed = true }
            if let w = st.waiter {
                st.waiter = nil
                return w
            }
            st.queue.append((bytes: bytes, fin: fin))
            return nil
        }
        waiter?.resume(returning: (bytes: bytes, fin: fin))
    }

    /// Terminates the stream receive side with `error`.
    public func fail(_ error: any Error) {
        let waiter: CheckedContinuation<(bytes: [UInt8], fin: Bool)?, any Error>? = recv.withLock {
            st in
            guard !st.closed else { return nil }
            st.closed = true
            st.error = error
            let w = st.waiter
            st.waiter = nil
            return w
        }
        waiter?.resume(throwing: error)
    }

    /// Awaits the next ordered chunk from the peer, or `nil` after EOF.
    public func receive() async throws -> (bytes: [UInt8], fin: Bool)? {
        try await withCheckedThrowingContinuation { cont in
            enum Immediate {
                case item((bytes: [UInt8], fin: Bool))
                case eof
                case fail(any Error)
                case park
            }
            let imm: Immediate = recv.withLock { st in
                if !st.queue.isEmpty { return .item(st.queue.removeFirst()) }
                if st.closed {
                    if let e = st.error { return .fail(e) }
                    return .eof
                }
                st.waiter = cont
                return .park
            }
            switch imm {
                case .item(let i): cont.resume(returning: i)
                case .eof: cont.resume(returning: nil)
                case .fail(let e): cont.resume(throwing: e)
                case .park: break
            }
        }
    }

    /// Sends `bytes` (and optional `FIN`) on this stream.
    public func send(_ bytes: [UInt8], fin: Bool) async throws {
        try sendHandler(id, bytes, fin)
    }

    /// Resets the write side of this stream with `errorCode`.
    public func reset(errorCode: UInt64) {
        resetHandler(id, errorCode)
    }
}
