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
    private var nextOffset: UInt64 = 0
    private var segments: [UInt64: [UInt8]] = [:]
    public private(set) var finOffset: UInt64?

    public init() {}

    public mutating func insert(
        offset: UInt64,
        data: [UInt8],
        fin: Bool = false
    ) -> (bytes: [UInt8], fin: Bool) {
        let end = offset + UInt64(data.count)
        if fin { finOffset = end }
        if !data.isEmpty, end > nextOffset {
            if offset < nextOffset {
                let trim = Int(nextOffset - offset)
                segments[nextOffset] = Array(data.dropFirst(trim))
            }
            else if let existing = segments[offset], existing.count >= data.count {
                // duplicate segment
            }
            else {
                segments[offset] = data
            }
        }
        var out: [UInt8] = []
        while let seg = segments.removeValue(forKey: nextOffset) {
            out.append(contentsOf: seg)
            nextOffset += UInt64(seg.count)
            let stale = segments.keys.filter { $0 < nextOffset }
            for k in stale {
                if let s = segments.removeValue(forKey: k), k + UInt64(s.count) > nextOffset {
                    let trim = Int(nextOffset - k)
                    segments[nextOffset] = Array(s.dropFirst(trim))
                }
            }
        }
        let reachedFin = (finOffset != nil && nextOffset >= finOffset!)
        return (out, reachedFin)
    }
}

/// Strictly-Sendable ``QUICStream`` channel used by portable QUIC client and server connections.
public final class PortableQUICStream: QUICStream, @unchecked Sendable {
    public let id: QUICStreamID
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

    public func send(_ bytes: [UInt8], fin: Bool) async throws {
        try sendHandler(id, bytes, fin)
    }

    public func reset(errorCode: UInt64) {
        resetHandler(id, errorCode)
    }
}
