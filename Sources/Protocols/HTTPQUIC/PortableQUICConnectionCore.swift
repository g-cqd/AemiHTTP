public import HTTPCore
internal import HTTPTransport
public import Synchronization

//
//  PortableQUICConnectionCore.swift
//  HTTPQUIC
//
//  The send path the portable QUIC client and server connections share: stream data, resets and
//  returned credit, each taking the connection's lock through ``withSendState(_:)`` and putting
//  datagrams on the wire through ``transmit(_:)``.
//

/// A portable QUIC connection as the shared send path sees it: locked state and a socket.
public protocol PortableQUICConnectionCore: AnyObject, Sendable {
    /// The connection's state type.
    associatedtype SendState: PortableQUICSendState

    /// The connection's state behind its lock.
    var core: Mutex<SendState> { get }

    /// Puts one datagram on the wire.
    func transmit(_ datagram: [UInt8]) throws

    /// Sends pending ACK and credit frames now.
    func flushControlFrames() throws

    /// The timer that sends a delayed 1-RTT ACK at its deadline.
    var ackTimer: QUICAckTimer { get }

    /// Closes the connection after `error`; a transport violation names its RFC 9000 §20.1 code.
    func close(after error: QUICProtocolError) async

    /// Applies the frames of one authenticated packet of `space`.
    func processFrames(_ frames: [QUICFrame], space: QUICPacketSpace) async throws
}

extension PortableQUICConnectionCore {
    /// Runs `body` with exclusive access to the connection's state.
    func withSendState<R: Sendable, E: Error>(
        _ body: (inout SendState) throws(E) -> R
    ) throws(E) -> R {
        try core.withLock { st throws(E) in try body(&st) }
    }
    /// The largest stream payload per packet, so every datagram fits a 1,280-byte path MTU.
    static var maximumStreamChunk: Int { 1_150 }

    /// Sends `bytes` on stream `sid`, one packet per chunk, with FIN on the last when `fin`.
    public func sendStreamData(streamID sid: QUICStreamID, bytes: [UInt8], fin: Bool) throws {
        var index = 0
        repeat {
            let end = min(index + Self.maximumStreamChunk, bytes.count)
            let chunk = index < end ? Array(bytes[index ..< end]) : []
            let isLast = end == bytes.count
            let packet = try withSendState { st in
                try st.sealStreamChunk(chunk, on: sid, fin: fin, isLast: isLast)
            }
            try transmit(packet)
            index = end
        } while index < bytes.count
    }

    /// Resets the sending side of stream `sid` with `errorCode`.
    public func sendResetStream(streamID sid: QUICStreamID, errorCode: UInt64) {
        let packet = withSendState { st in st.sealReset(sid, errorCode: errorCode) }
        if let packet { try? transmit(packet) }
    }

    /// Arms the delayed-ACK timer for the 1-RTT ACK still owed, if any (RFC 9000 §13.2.1).
    public func scheduleDelayedAck() {
        let deadline = withSendState { st in
            st.ackNeeded[.application] == true ? st.ackSchedule.deadline : nil
        }
        if let deadline { ackTimer.arm(at: deadline) }
    }

    /// Starts the delayed-ACK timer; it flushes whatever ACK is due when it fires.
    public func startAckTimer() {
        ackTimer.start { [weak self] in
            guard let self else {
                return
            }
            try? flushControlFrames()
        }
    }

    /// Processes one packet's frames unless its number was received before (RFC 9000 §12.3).
    public func processIfFresh(
        _ number: UInt64,
        in space: QUICPacketSpace,
        frames: [QUICFrame]
    ) async throws {
        let fresh = withSendState { st in st.recordReceived(number, in: space, frames: frames) }
        if fresh { try await processFrames(frames, space: space) }
    }

    /// Refuses a packet carrying frames its packet type may not (RFC 9000 §12.4): closes and throws.
    public func requirePermittedFrames(
        _ frames: [QUICFrame], in space: QUICPacketSpace
    ) async throws {
        if let violation = QUICFrame.packetTypeViolation(in: frames, space: space) {
            try await settle([], violation: violation) { _ in
                // Nothing was accepted from this packet.
            }
        }
    }

    /// Ends a batch of frames: after a violation, closes the connection and throws it; otherwise
    /// announces each stream the peer opened through `announce` and hands every reader its bytes.
    public func settle(
        _ deliveries: [PortableQUICDelivery],
        violation: QUICProtocolError?,
        announce: (PortableQUICStream) -> Void
    ) async throws {
        if let violation {
            await close(after: violation)
            throw violation
        }
        for delivery in deliveries where delivery.isNew { announce(delivery.stream) }
        for delivery in deliveries { delivery.deliver() }
    }

    /// Returns credit for bytes the application read, sending MAX_* frames when they are due.
    public func returnCredit(_ count: Int, on sid: QUICStreamID) {
        let due = withSendState { st in
            st.ledger.consumed(count, on: sid)
            return !st.closed && st.ledger.hasControlFrames
        }
        if due { try? flushControlFrames() }
    }

    /// Creates the channel for stream `sid`, wired to this connection's send path and credit.
    public func makeStream(_ sid: QUICStreamID) -> PortableQUICStream {
        PortableQUICStream(
            id: sid,
            direction: sid.isBidirectional ? .bidirectional : .unidirectional,
            send: { [weak self] id, bytes, fin in
                guard let self else { throw TransportError.closed }
                try sendStreamData(streamID: id, bytes: bytes, fin: fin)
            },
            reset: { [weak self] id, code in
                self?.sendResetStream(streamID: id, errorCode: code)
            },
            consumed: { [weak self] id, count in
                self?.returnCredit(count, on: id)
            }
        )
    }
}
