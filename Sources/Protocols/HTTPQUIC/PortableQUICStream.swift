public import HTTPCore
public import HTTPTransport
internal import Synchronization

/// Strictly-Sendable ``QUICStream`` channel used by portable QUIC client and server connections.
public final class PortableQUICStream: QUICStream, Sendable {
    /// QUIC stream identifier.
    public let id: QUICStreamID
    /// Stream directionality (bidirectional or unidirectional).
    public let direction: QUICStreamDirection
    private let sendHandler: @Sendable (QUICStreamID, [UInt8], Bool) throws -> Void
    private let resetHandler: @Sendable (QUICStreamID, UInt64) -> Void
    private let consumedHandler: (@Sendable (QUICStreamID, Int) -> Void)?

    private struct RecvState {
        var buffered: [UInt8] = []
        var bufferedFin = false
        var waiter: CheckedContinuation<(bytes: [UInt8], fin: Bool)?, any Error>?
        var closed = false
        var error: (any Error)?
    }

    private let recv = Mutex(RecvState())

    /// Creates a stream channel backed by `send` and `reset` callbacks.
    ///
    /// `consumed`, when given, learns how many bytes each ``receive()`` handed to the consumer, so
    /// the connection can return flow-control credit for data the application actually took. It is
    /// called outside the stream's lock, on the receiving task.
    public init(
        id: QUICStreamID,
        direction: QUICStreamDirection,
        send: @escaping @Sendable (QUICStreamID, [UInt8], Bool) throws -> Void,
        reset: @escaping @Sendable (QUICStreamID, UInt64) -> Void,
        consumed: (@Sendable (QUICStreamID, Int) -> Void)? = nil
    ) {
        self.id = id
        self.direction = direction
        self.sendHandler = send
        self.resetHandler = reset
        self.consumedHandler = consumed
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
            if st.buffered.isEmpty {
                st.buffered = bytes
            }
            else if !bytes.isEmpty {
                st.buffered.append(contentsOf: bytes)
            }
            if fin { st.bufferedFin = true }
            return nil
        }
        waiter?.resume(returning: (bytes: bytes, fin: fin))
    }

    /// Ends the receive side because the peer reset the stream with `errorCode` (RFC 9000 §19.4).
    public func failAsReset(errorCode: UInt64) {
        fail(QUICProtocolError.connectionClosed(errorCode: errorCode, reason: "stream reset"))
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
        let chunk = try await nextChunk()
        if let chunk, !chunk.bytes.isEmpty { consumedHandler?(id, chunk.bytes.count) }
        return chunk
    }

    private func nextChunk() async throws -> (bytes: [UInt8], fin: Bool)? {
        try await withCheckedThrowingContinuation { cont in
            enum Immediate {
                case item((bytes: [UInt8], fin: Bool))
                case eof
                case fail(any Error)
                case park
            }
            let imm: Immediate = recv.withLock { st in
                if !st.buffered.isEmpty || st.bufferedFin {
                    var out: [UInt8] = []
                    swap(&out, &st.buffered)
                    let fin = st.bufferedFin
                    st.bufferedFin = false
                    return .item((bytes: out, fin: fin))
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
