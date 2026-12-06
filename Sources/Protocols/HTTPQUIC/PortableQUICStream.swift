public import HTTPCore
public import HTTPTransport
internal import Synchronization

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
        guard !bytes.isEmpty || fin else {
            return
        }
        let waiter: CheckedContinuation<(bytes: [UInt8], fin: Bool)?, any Error>? = recv.withLock {
            st in
            guard !st.closed else {
                return nil
            }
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
            guard !st.closed else {
                return nil
            }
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
                if !st.queue.isEmpty {
                    return .item(st.queue.removeFirst())
                }
                if st.closed {
                    if let e = st.error {
                        return .fail(e)
                    }
                    return .eof
                }
                st.waiter = cont
                return .park
            }
            switch imm {
                case .item(let i):
                    cont.resume(returning: i)
                case .eof:
                    cont.resume(returning: nil)
                case .fail(let e):
                    cont.resume(throwing: e)
                case .park:
                    break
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

    deinit {
        // Closed explicitly via reset/fail/EOF.
    }
}
