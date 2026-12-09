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

    /// The delayed-ACK, loss detection and idle timers.
    var timers: PortableQUICTimers { get }

    /// Closes the connection once, sending `closeFrame` when one is given and keys allow, or
    /// nothing at all, as an idle timeout does.
    func close(sending closeFrame: QUICFrame?) async

    /// Which end of the connection this is.
    static var role: QUICEndpointRole { get }

    /// Makes a stream the peer opened available to the application.
    func announce(_ stream: PortableQUICStream)

    /// Applies MAX_STREAMS grants from the peer (RFC 9000 §19.11).
    func streamsGranted(_ grants: [(bidirectional: Bool, maximum: UInt64)])

    /// Feeds contiguous CRYPTO data of `space` to TLS and sends what the handshake produces.
    func receiveCrypto(_ data: [UInt8], space: QUICPacketSpace) async throws
}

extension PortableQUICConnectionCore {
    /// Runs `body` with exclusive access to the connection's state.
    func withSendState<R: Sendable, E: Error>(
        _ body: (inout SendState) throws(E) -> R
    ) throws(E) -> R {
        try core.withLock { st throws(E) in try body(&st) }
    }

    /// Sends `bytes` on stream `sid`, one packet per chunk, with FIN on the last when `fin`.
    public func sendStreamData(streamID sid: QUICStreamID, bytes: [UInt8], fin: Bool) throws {
        try withSendState { st throws(TransportError) in
            guard !st.closed else {
                throw TransportError.closed
            }
            st.transport.sendQueue.enqueue(bytes, on: sid, fin: fin)
        }
        try flushQueuedStreamData()
    }

    /// Sends what the congestion window and the peer's credit now allow of the queued stream data.
    ///
    /// Runs after every write, ACK and credit grant: whatever opened room is what releases data.
    public func flushQueuedStreamData() throws {
        let (packets, nextPacing) = try withSendState { st in try st.sealQueuedStreamData() }
        for packet in packets { try transmit(packet) }
        if !packets.isEmpty { scheduleLossDetection() }
        if let nextPacing { timers.pacing.arm(at: nextPacing) }
    }

    /// Resets the sending side of stream `sid` with `errorCode`.
    public func sendResetStream(streamID sid: QUICStreamID, errorCode: UInt64) {
        let packet = withSendState { st in st.sealReset(sid, errorCode: errorCode) }
        if let packet { try? transmit(packet) }
    }

    /// Arms the delayed-ACK timer for the 1-RTT ACK still owed, if any (RFC 9000 §13.2.1).
    public func scheduleDelayedAck() {
        let deadline = withSendState { st in
            st.transport.ackNeeded[.application] == true ? st.transport.ackSchedule.deadline : nil
        }
        if let deadline { timers.ack.arm(at: deadline) }
    }

    /// Decodes a received datagram outside the state lock using the current receive protectors,
    /// including the next 1-RTT key phase so RFC 9001 §6 peer Key Updates authenticate on both
    /// server and client.
    public func decodeDatagram(
        _ datagram: [UInt8],
        includeInitial: Bool = true
    ) throws(QUICProtocolError) -> [QUICDecodedPacket] {
        let snapshot = withSendState { st in
            (
                st.localConnectionID.count,
                includeInitial ? st.initialReceive : nil,
                st.handshakeReceive,
                st.applicationReceive,
                st.applicationReceiveNext,
                st.receiveKeyPhase,
                st.transport.largestRecvPN
            )
        }
        return try QUICPacketCodec.decodeDatagram(
            datagram,
            localCIDLength: snapshot.0,
            initialProtector: snapshot.1,
            handshakeProtector: snapshot.2,
            applicationProtector: snapshot.3,
            nextApplicationProtector: snapshot.4,
            currentKeyPhase: snapshot.5,
            largestReceived: snapshot.6
        )
    }

    /// Starts the delayed-ACK and loss detection timers.
    public func startTimers() {
        timers.ack.start { [weak self] in
            try? self?.flushControlFrames()
        }
        timers.loss.start { [weak self] in
            self?.handleLossDetectionTimeout()
        }
        timers.pacing.start { [weak self] in
            try? self?.flushQueuedStreamData()
        }
    }

    /// Closes the connection with an application error code (RFC 9000 §19.19).
    public func close(errorCode: UInt64) async {
        await close(sending: .applicationClose(errorCode))
    }

    /// Closes the connection after `error` with the code it mandates, or silently after the peer's
    /// own close (``QUICFrame/closing(after:)``).
    public func close(after error: any Error) async {
        await close(sending: .closing(after: error))
    }

    /// Discards the connection without a word, as an idle timeout does (RFC 9000 §10.1).
    public func discard() async {
        await close(sending: nil)
    }

    /// Records a datagram received, restarting the idle timer when it was authenticated (§10.1).
    ///
    /// The timer only notices a later deadline when it wakes, so adopting the peer's shorter idle
    /// timeout at the end of the handshake re-arms it.
    public func noteActivity(authenticated: Bool) {
        if withSendState({ $0.noteActivity(authenticated: authenticated) }) {
            startIdleTimer()
        }
    }

    /// Starts the timer that discards the connection once its idle deadline passes (§10.1),
    /// replacing any running one.
    ///
    /// It sleeps until the deadline and re-arms when activity moved it later, so an idle endpoint
    /// does not wake for connections that are busy.
    public func startIdleTimer() {
        let task = Task { [weak self] in
            while let deadline = self?.core.withLock({ $0.closed ? nil : $0.idleDeadline }) {
                try? await Task.sleep(until: deadline, clock: .continuous)
                guard !Task.isCancelled, let self else {
                    return
                }
                if core.withLock({ ContinuousClock.now >= $0.idleDeadline }) {
                    await discard()
                    return
                }
            }
        }
        timers.replaceIdle(with: task)
    }

    /// The probe space of a client whose address is not yet validated (RFC 9002 §6.2.2.1).
    private static func unvalidatedProbeSpace(_ st: SendState) -> QUICPacketSpace? {
        guard role == .client, !st.handshakeComplete else {
            return nil
        }
        return st.handshakeSend == nil ? .initial : .handshake
    }

    /// Arms the loss detection timer for the current state (RFC 9002 Appendix A.8).
    public func scheduleLossDetection() {
        let deadline = withSendState { st in
            st.transport.recovery.lossDetectionDeadline(
                handshakeConfirmed: st.transport.handshakeConfirmed,
                unvalidatedProbeSpace: Self.unvalidatedProbeSpace(st)
            )?
            .deadline
        }
        if let deadline { timers.loss.arm(at: deadline) }
    }

    /// Declares packets lost or sends a probe when the loss detection timer fires, then re-arms.
    func handleLossDetectionTimeout() {
        let packets = withSendState { st -> [[UInt8]] in
            let timeouts = st.transport.recovery.onLossDetectionTimeout(
                handshakeConfirmed: st.transport.handshakeConfirmed,
                unvalidatedProbeSpace: Self.unvalidatedProbeSpace(st)
            )
            let padding = Self.role == .client ? QUICPacketCodec.minimumInitialDatagramSize : 0
            return timeouts.flatMap { st.sealLossRecovery($0, clientInitialPadding: padding) }
        }
        for packet in packets { try? transmit(packet) }
        scheduleLossDetection()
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

    /// Applies the frames of one authenticated packet of `space`; a violation closes the
    /// connection with the code it mandates and is rethrown.
    public func processFrames(_ frames: [QUICFrame], space: QUICPacketSpace) async throws {
        let batch: PortableQUICFrameBatch
        do {
            if let misplaced = QUICFrame.packetTypeViolation(in: frames, space: space) {
                throw misplaced
            }
            batch = try withSendState { st throws(QUICProtocolError) in
                try st.applyFrames(frames, space: space, role: Self.role, makeStream: makeStream)
            }
        }
        catch {
            await close(after: error)
            throw error
        }
        scheduleLossDetection()
        // An ACK may have opened the congestion window, a MAX_DATA or MAX_STREAM_DATA the credit.
        try? flushQueuedStreamData()
        for delivery in batch.deliveries where delivery.isNew { announce(delivery.stream) }
        for delivery in batch.deliveries { delivery.deliver() }
        if !batch.streamGrants.isEmpty { streamsGranted(batch.streamGrants) }
        try resend(batch.lostFrames)
        try answer(batch.pathChallenges)
        guard !batch.cryptoData.isEmpty else {
            return
        }
        do {
            try await receiveCrypto(batch.cryptoData, space: space)
        }
        catch {
            await close(after: error)
            throw error
        }
        scheduleLossDetection()
    }

    /// Sends each lost frame again in its own tracked 1-RTT packet (RFC 9000 §13.3).
    func resend(_ frames: [QUICFrame]) throws {
        for frame in frames {
            let packet = try withSendState { st throws(QUICProtocolError) -> [UInt8]? in
                guard !st.closed, let protector = st.applicationSend else {
                    return nil
                }
                return try st.sealApplication([frame], tracking: [frame], protector: protector)
            }
            if let packet { try transmit(packet) }
        }
    }

    /// Echoes every PATH_CHALLENGE of a packet in one 1-RTT packet (RFC 9000 §8.2.2).
    func answer(_ challenges: [[UInt8]]) throws {
        guard !challenges.isEmpty else {
            return
        }
        let packet = try withSendState { st throws(QUICProtocolError) -> [UInt8]? in
            guard !st.closed, let protector = st.applicationSend else {
                return nil
            }
            let responses = challenges.map(QUICFrame.pathResponse)
            return try st.sealApplication(responses, tracking: [], protector: protector)
        }
        if let packet { try transmit(packet) }
    }

    /// Returns credit for bytes the application read, sending MAX_* frames when they are due.
    public func returnCredit(_ count: Int, on sid: QUICStreamID) {
        let due = withSendState { st in
            st.transport.ledger.consumed(count, on: sid)
            return !st.closed && st.transport.ledger.hasControlFrames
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
