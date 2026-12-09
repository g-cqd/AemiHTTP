public import HTTPCore
internal import HTTPTransport

//
//  PortableQUICSendState.swift
//  HTTPQUIC
//
//  The state the portable QUIC client and server connections share once 1-RTT keys exist, and what
//  is done with it under the connection's lock: sealing packets, accepting STREAM and RESET_STREAM
//  frames through the ``QUICStreamLedger``, and dropping the channels of finished streams. Written
//  once for both roles.
//

/// The 1-RTT sending state of a portable QUIC connection, held under the connection's lock.
public protocol PortableQUICSendState {
    /// The transport state both roles share.
    var transport: PortableQUICTransportState { get }
    /// Whether the connection was closed.
    var closed: Bool { get }
    /// The connection ID the peer chose, which every packet sent to it carries.
    var peerConnectionID: [UInt8] { get }
    /// This endpoint's connection ID, the source ID of its long-header packets.
    var localConnectionID: [UInt8] { get }
    /// The packet protection for Initial packets this endpoint sends.
    var initialSend: QUICPacketProtection { get }
    /// The packet protection for Initial packets this endpoint receives.
    var initialReceive: QUICPacketProtection { get }
    /// The packet protection for Handshake packets this endpoint sends, once derived.
    var handshakeSend: QUICPacketProtection? { get set }
    /// The packet protection for Handshake packets this endpoint receives, once derived.
    var handshakeReceive: QUICPacketProtection? { get set }
    /// The packet protection for 1-RTT packets this endpoint receives, once derived.
    var applicationReceive: QUICPacketProtection? { get set }
    /// The 1-RTT receive protection of the next key phase (RFC 9001 §6).
    var applicationReceiveNext: QUICPacketProtection? { get set }
    /// The token a client's Initial packets carry after a Retry; empty otherwise.
    var initialToken: [UInt8] { get }
    /// Whether the TLS handshake completed.
    var handshakeComplete: Bool { get }
    /// The packet protection for 1-RTT packets this endpoint sends, once derived.
    var applicationSend: QUICPacketProtection? { get set }
    /// The key phase bit of the current sending keys (RFC 9001 §6).
    var sendKeyPhase: Bool { get set }
    /// The key phase bit of the current receiving keys (RFC 9001 §6).
    var receiveKeyPhase: Bool { get set }

    /// RFC 9000 §10.1: when the connection may be discarded for inactivity.
    var idle: QUICIdleTimer { get set }
}

extension PortableQUICSendState {
    /// Restarts the idle timer for the first ack-eliciting packet sent since the last receive.
    public mutating func noteAckElicitingSent() {
        idle.recordAckElicitingSend(at: .now)
    }

    /// Restarts the idle timer for an authenticated datagram; adopts the peer's timeout once the
    /// handshake is done, returning `true` then: the deadline may have moved earlier.
    @discardableResult
    public mutating func noteActivity(authenticated: Bool) -> Bool {
        let now = ContinuousClock.now
        if authenticated { idle.recordActivity(at: now) }
        guard handshakeComplete, !idle.handshakeComplete else {
            return false
        }
        let peer = transport.peerTransportParameters
        idle.handshakeCompleted(
            peerIdleTimeout: peer.map { .milliseconds(Int64(clamping: $0.maxIdleTimeoutMs)) },
            at: now
        )
        return true
    }

    /// When the connection expires, with the idle period at least three probe timeouts (§10.1).
    public var idleDeadline: ContinuousClock.Instant {
        idle.deadline(probeTimeout: transport.recovery.ptoDuration(for: .application))
    }

    /// Seals `frames` into the next 1-RTT packet; loss recovery tracks it when `tracking` is not empty.
    public mutating func sealApplication(
        _ frames: [QUICFrame],
        tracking retransmittable: [QUICFrame],
        protector: QUICPacketProtection
    ) throws(QUICProtocolError) -> [UInt8] {
        let activeProtector = try prepareApplicationSendProtector(protector)
        // Two protocol properties cannot be borrowed inout at once. Swap them out rather than copy
        // them, so each stays uniquely referenced and is mutated in place, not duplicated.
        var packetNumbers: [QUICPacketSpace: UInt64] = [:]
        var lossRecovery = QUICLossRecovery()
        swap(&packetNumbers, &transport.nextPN)
        swap(&lossRecovery, &transport.recovery)
        defer {
            swap(&packetNumbers, &transport.nextPN)
            swap(&lossRecovery, &transport.recovery)
        }
        let packet = try QUICPacketCodec.sealApplication(
            frames,
            tracking: retransmittable,
            dcid: peerConnectionID,
            keyPhase: sendKeyPhase,
            protector: activeProtector,
            packetNumbers: &packetNumbers,
            recovery: &lossRecovery
        )
        transport.applicationPacketsEncrypted &+= 1
        if !retransmittable.isEmpty { noteAckElicitingSent() }
        return packet
    }

    /// Records FIN or RESET_STREAM sent on `sid` and drops the stream if it is now finished.
    public mutating func finishSending(_ sid: QUICStreamID) {
        transport.ledger.finishSending(sid)
        forgetFreedStreams()
    }

    /// Drops the channel and send offset of every stream the ledger freed.
    public mutating func forgetFreedStreams() {
        for sid in transport.ledger.takeFreed() {
            transport.streamBoxes[sid] = nil
            transport.streamSendOffset[sid] = nil
        }
    }

    /// Records packet `number` of `space`; `false` means a duplicate, not to be processed (§12.3).
    public mutating func recordReceived(
        _ number: UInt64,
        in space: QUICPacketSpace,
        frames: [QUICFrame]
    ) -> Bool {
        var record = transport.receivedPackets.removeValue(forKey: space) ?? QUICReceivedPackets()
        defer { transport.receivedPackets[space] = record }
        let previousLargest = record.largest
        guard record.insert(number) else {
            return false
        }
        transport.largestRecvPN[space] = record.largest
        let eliciting = frames.contains(where: \.isAckEliciting)
        if eliciting { transport.ackNeeded[space] = true }
        if space == .application {
            transport.ackSchedule.received(
                number,
                isAckEliciting: eliciting,
                isLargest: previousLargest.map { number > $0 } ?? true,
                received: record,
                at: .now
            )
        }
        return true
    }

    /// The ACK frame reporting what `space` received, whether or not one is owed.
    public mutating func ack(for space: QUICPacketSpace) -> QUICFrame? {
        // Initial and Handshake ACKs carry no delay (RFC 9000 §13.2.5); 1-RTT ones report theirs.
        let delay =
            space == .application
            ? transport.ackSchedule.delayField(at: .now, exponent: Self.ackDelayExponent) : 0
        guard let ack = transport.receivedPackets[space]?.ackFrame(delay: delay) else {
            return nil
        }
        transport.ackNeeded[space] = false
        if space == .application { transport.ackSchedule.acknowledged() }
        return ack
    }

    /// The ack_delay_exponent both portable connections advertise (RFC 9000 §18.2).
    static var ackDelayExponent: UInt64 { QUICTransportParameters().ackDelayExponent }

    /// Seals pending credit frames with any 1-RTT ACK owed, or the ACK alone once it is due.
    ///
    /// Returns `nil` when nothing needs sending yet. Credit frames are tracked for retransmission
    /// (RFC 9000 §13.3); an ACK is not.
    public mutating func sealControlPacket() throws(QUICProtocolError) -> [UInt8]? {
        guard !closed, let protector = applicationSend else {
            return nil
        }
        let control = transport.ledger.takeControlFrames()
        let ack = control.isEmpty ? takeAckIfDue(for: .application) : takeAck(for: .application)
        let frames = control + (ack.map { [$0] } ?? [])
        guard !frames.isEmpty else {
            return nil
        }
        return try sealApplication(frames, tracking: control, protector: protector)
    }

    /// The ACK `space` owes if it must go now; a 1-RTT ACK may wait for its deadline (§13.2.1).
    public mutating func takeAckIfDue(for space: QUICPacketSpace) -> QUICFrame? {
        guard space != .application || transport.ackSchedule.isDue(at: .now) else {
            return nil
        }
        return takeAck(for: space)
    }

    /// The ACK `space` owes, if one is owed (RFC 9000 §13.2.1).
    public mutating func takeAck(for space: QUICPacketSpace) -> QUICFrame? {
        guard transport.ackNeeded[space] == true else {
            return nil
        }
        return ack(for: space)
    }

    /// Seals the queued stream data the congestion window, peer credit, and RFC 9002 §7.7 pacer
    /// allow now, coalescing consecutive small STREAM frames into a single 1-RTT packet up to
    /// ``QUICSendQueue/defaultChunkSize`` bytes of payload.
    ///
    /// Any pending credit frames and ACK owed ride the first packet. Each packet fits 1,280 bytes.
    /// When the pacer defers remaining queued data, `nextPacing` is the instant to flush again.
    mutating func sealQueuedStreamData(
        at now: ContinuousClock.Instant = .now
    ) throws -> (packets: [[UInt8]], nextPacing: ContinuousClock.Instant?) {
        guard !closed, let protector = applicationSend else {
            throw TransportError.closed
        }
        guard !transport.sendQueue.isEmpty else {
            return ([], nil)
        }
        let cwnd = transport.recovery.congestionWindow
        let cwndRoom = max(0, cwnd - transport.recovery.bytesInFlight)
        guard cwndRoom > 0 else {
            return ([], nil)
        }
        let rtt = transport.recovery.smoothedRTT
        let paced = transport.pacer.budget(cwnd: cwnd, smoothedRTT: rtt, at: now)
        let window = min(cwndRoom, paced.allowance)
        guard window > 0 else {
            return ([], paced.nextSend)
        }

        let chunks = transport.sendQueue.take(window: window)
        var packets: [[UInt8]] = []
        var currentFrames: [QUICFrame] = []
        var currentBytes = 0
        var controlAttached = false

        func flushPacket() throws {
            guard !currentFrames.isEmpty else {
                return
            }
            if !controlAttached {
                controlAttached = true
                currentFrames += transport.ledger.takeControlFrames()
                if let ack = takeAck(for: .application) { currentFrames.append(ack) }
            }
            let sealed = try sealApplication(
                currentFrames,
                tracking: currentFrames,
                protector: protector
            )
            transport.pacer.recordSent(sealed.count, cwnd: cwnd, smoothedRTT: rtt, at: now)
            packets.append(sealed)
            currentFrames.removeAll(keepingCapacity: true)
            currentBytes = 0
        }

        // Conservative per-STREAM-frame header overhead (1 type + up to 8 id + 8 offset + 2 len).
        let streamFrameOverhead = 19
        let maxCoalescedPayload = QUICSendQueue.defaultChunkSize

        for chunk in chunks {
            transport.streamSendOffset[chunk.stream] = chunk.offset + UInt64(chunk.data.count)
            let frameSize = streamFrameOverhead + chunk.data.count
            if !currentFrames.isEmpty, currentBytes + frameSize > maxCoalescedPayload {
                try flushPacket()
            }
            currentFrames.append(
                .stream(
                    id: chunk.stream.rawValue,
                    offset: chunk.offset,
                    fin: chunk.fin,
                    data: chunk.data
                )
            )
            currentBytes += frameSize
            if chunk.fin { finishSending(chunk.stream) }
        }
        try flushPacket()

        var nextPacing: ContinuousClock.Instant?
        if !transport.sendQueue.isEmpty, transport.recovery.bytesInFlight < cwnd {
            nextPacing = transport.pacer.budget(cwnd: cwnd, smoothedRTT: rtt, at: now).nextSend
        }
        return (packets, nextPacing)
    }

    /// Tracks the channel of stream `sid` and grants it the peer's initial send credit.
    public mutating func track(_ box: PortableQUICStream, role: QUICEndpointRole) {
        transport.streamBoxes[box.id] = box
        let credit = initialPeerCredit(for: box.id, role: role)
        transport.sendQueue.peerGranted(stream: box.id, upTo: credit)
    }

    /// Records the peer's flow-control limits from its transport parameters (RFC 9000 §18.2).
    public mutating func adoptPeerLimits(_ params: QUICTransportParameters) {
        transport.peerTransportParameters = params
        transport.sendQueue.peerGranted(connection: params.initialMaxData)
        transport.recovery.adoptPeerMaxAckDelay(.milliseconds(Int64(params.maxAckDelayMs)))
    }

    /// The peer's initial credit for stream `sid`, seen from this endpoint as the sender
    /// (RFC 9000 §18.2): the peer's `_bidi_local` for a stream it opened, `_bidi_remote` for one this
    /// endpoint opened, and `_uni` for this endpoint's unidirectional streams.
    func initialPeerCredit(for sid: QUICStreamID, role: QUICEndpointRole) -> UInt64 {
        guard let params = transport.peerTransportParameters else {
            return 0
        }
        guard sid.isBidirectional else {
            return params.initialMaxStreamDataUni
        }
        let peerOpened = sid.isClientInitiated == (role == .server)
        return peerOpened
            ? params.initialMaxStreamDataBidiLocal : params.initialMaxStreamDataBidiRemote
    }

    /// Buffers CRYPTO data of `space` and returns what is now contiguous for TLS (RFC 9000 §7.5).
    public mutating func acceptCrypto(
        offset: UInt64,
        data: [UInt8],
        in space: QUICPacketSpace
    ) throws(QUICProtocolError) -> [UInt8] {
        var reassembler = transport.cryptoReassemblers[space] ?? .crypto()
        defer { transport.cryptoReassemblers[space] = reassembler }
        do {
            return try reassembler.accept(offset: offset, data: data).bytes
        }
        catch {
            throw .transport(.cryptoBufferExceeded, error.reason)
        }
    }

    /// Checks a peer's ACK frame and applies it to loss recovery (RFC 9000 §13.1, §19.3).
    ///
    /// Returns the frames of packets it declared lost, for the caller to resend.
    public mutating func applyAck(
        _ frame: QUICFrame,
        in space: QUICPacketSpace
    ) throws(QUICProtocolError) -> [QUICFrame] {
        guard case .ack(let largest, let delayField, let firstRange, let extra) = frame else {
            return []
        }
        // Handshake-space ACK delays are not used (RFC 9002 §5.3); the exponent default is 3.
        let exponent = transport.peerTransportParameters?.ackDelayExponent ?? 3
        let delay =
            space == .application
            ? QUICLossRecovery.ackDelay(field: delayField, exponent: exponent) : .zero
        return
            try transport.recovery
            .validatedAck(
                space: space,
                largest: largest,
                delay: delay,
                firstRange: firstRange,
                extraRanges: extra,
                sentUpTo: transport.nextPN[space] ?? 0
            )
            .lostFrames
    }

    /// Applies the frames of one authenticated packet of `space`, received by an endpoint of
    /// `role`, and gathers what must happen once the lock is released.
    ///
    /// Throws the connection error a frame mandates (RFC 9000 §19), or the peer's own close.
    public mutating func applyFrames(
        _ frames: [QUICFrame],
        space: QUICPacketSpace,
        role: QUICEndpointRole,
        makeStream: (QUICStreamID) -> PortableQUICStream
    ) throws(QUICProtocolError) -> PortableQUICFrameBatch {
        var batch = PortableQUICFrameBatch()
        for frame in frames {
            switch frame {
                case .ack:
                    let lost = try applyAck(frame, in: space)
                    if space == .application { batch.lostFrames += lost }
                case .crypto(let offset, let data):
                    batch.cryptoData += try acceptCrypto(offset: offset, data: data, in: space)
                case .stream, .resetStream, .stopSending:
                    let delivery = try applyStreamFrame(frame, role: role, makeStream: makeStream)
                    if let delivery { batch.deliveries.append(delivery) }
                case .maxStreams(let bidirectional, let maximum):
                    batch.streamGrants.append((bidirectional, maximum))
                case .maxData, .maxStreamData:
                    try applyCreditFrame(frame)
                case .pathChallenge(let payload):
                    batch.pathChallenges.append(payload)
                case .newToken, .handshakeDone:
                    try applyServerOnlyFrame(frame, role: role)
                case .connectionClose(_, let code, _, let reason):
                    throw .connectionClosed(errorCode: code, reason: reason)
                default:
                    break
            }
        }
        return batch
    }

    /// Applies MAX_DATA or MAX_STREAM_DATA: the peer raised the credit this endpoint sends within
    /// (RFC 9000 §19.9, §19.10).
    private mutating func applyCreditFrame(_ frame: QUICFrame) throws(QUICProtocolError) {
        switch frame {
            case .maxData(let maximum):
                transport.sendQueue.peerGranted(connection: maximum)
            case .maxStreamData(let rawID, let maximum):
                // §19.10: only meaningful on a stream this endpoint can send on.
                try transport.ledger.requireSendSide(QUICStreamID(rawID))
                transport.sendQueue.peerGranted(stream: QUICStreamID(rawID), upTo: maximum)
            default:
                break
        }
    }

    /// Applies NEW_TOKEN or HANDSHAKE_DONE, which only a server sends (RFC 9000 §19.7, §19.20).
    private mutating func applyServerOnlyFrame(
        _ frame: QUICFrame,
        role: QUICEndpointRole
    ) throws(QUICProtocolError) {
        guard role == .client else {
            throw .transport(.protocolViolation, "server-only frame from a client")
        }
        // RFC 9001 §4.9.2: HANDSHAKE_DONE confirms the handshake; Handshake packets are no longer
        // sent, so nothing of that space is resent.
        if case .handshakeDone = frame {
            transport.handshakeConfirmed = true
            transport.recovery.discardSpace(.handshake)
        }
    }

    /// Applies a frame about one stream; returns what to hand its reader, if anything.
    private mutating func applyStreamFrame(
        _ frame: QUICFrame,
        role: QUICEndpointRole,
        makeStream: (QUICStreamID) -> PortableQUICStream
    ) throws(QUICProtocolError) -> PortableQUICDelivery? {
        switch frame {
            case .stream(let rawID, let offset, let fin, let data):
                return try acceptStream(
                    id: QUICStreamID(rawID),
                    offset: offset,
                    fin: fin,
                    data: data,
                    role: role,
                    makeStream: makeStream
                )
            case .resetStream(let rawID, let code, let finalSize):
                let stream = try acceptReset(id: QUICStreamID(rawID), finalSize: finalSize)
                return stream.map { .reset($0, code: code) }
            case .stopSending(let rawID, _):
                // §19.5: only meaningful on a stream this endpoint can send on.
                try transport.ledger.requireSendSide(QUICStreamID(rawID))
                return nil
            default:
                return nil
        }
    }

    /// Applies a STREAM frame: opens the channel of a new stream with `makeStream` and returns what
    /// to announce and deliver once the lock is released (`nil` for a finished stream's frame).
    public mutating func acceptStream(
        id sid: QUICStreamID,
        offset: UInt64,
        fin: Bool,
        data: [UInt8],
        role: QUICEndpointRole,
        makeStream: (QUICStreamID) -> PortableQUICStream
    ) throws(QUICProtocolError) -> PortableQUICDelivery? {
        let reception = try transport.ledger.receiveStream(
            id: sid,
            offset: offset,
            fin: fin,
            data: data
        )
        guard case .accepted(let isNew, let ready, let reachedFin) = reception else {
            return nil
        }
        if isNew { track(makeStream(sid), role: role) }
        defer { forgetFreedStreams() }
        return transport.streamBoxes[sid]
            .map {
                PortableQUICDelivery(stream: $0, isNew: isNew, bytes: ready, fin: reachedFin)
            }
    }

    /// Applies a RESET_STREAM frame and returns the channel to fail, if the stream was tracked.
    public mutating func acceptReset(
        id sid: QUICStreamID,
        finalSize: UInt64
    ) throws(QUICProtocolError) -> PortableQUICStream? {
        guard try transport.ledger.receiveReset(id: sid, finalSize: finalSize) == .reset else {
            return nil
        }
        defer { forgetFreedStreams() }
        return transport.streamBoxes[sid]
    }

    /// Seals a RESET_STREAM for `sid`, tracked by loss recovery so it is delivered reliably.
    mutating func sealReset(_ sid: QUICStreamID, errorCode: UInt64) -> [UInt8]? {
        guard !closed, let protector = applicationSend else {
            return nil
        }
        // What is still queued is abandoned; the final size is what actually left (§19.4).
        transport.sendQueue.drop(sid)
        let reset = QUICFrame.resetStream(
            streamID: sid.rawValue,
            errorCode: errorCode,
            finalSize: transport.streamSendOffset[sid] ?? 0
        )
        finishSending(sid)
        // RFC 9000 §13.3: RESET_STREAM is retransmitted until acknowledged.
        return try? sealApplication([reset], tracking: [reset], protector: protector)
    }
}
