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
    /// Whether the connection was closed.
    var closed: Bool { get }
    /// The connection ID the peer chose, which every packet sent to it carries.
    var peerConnectionID: [UInt8] { get }
    /// This endpoint's connection ID, the source ID of its long-header packets.
    var localConnectionID: [UInt8] { get }
    /// The packet protection for Initial packets this endpoint sends.
    var initialSend: QUICPacketProtection { get }
    /// The packet protection for Handshake packets this endpoint sends, once derived.
    var handshakeSend: QUICPacketProtection? { get }
    /// The token a client's Initial packets carry after a Retry; empty otherwise.
    var initialToken: [UInt8] { get }
    /// Whether the TLS handshake completed.
    var handshakeComplete: Bool { get }
    /// The packet protection for 1-RTT packets this endpoint sends, once derived.
    var applicationSend: QUICPacketProtection? { get }
    /// The key phase bit of the current sending keys (RFC 9001 §6).
    var sendKeyPhase: Bool { get }
    /// The next packet number of each packet number space.
    var nextPN: [QUICPacketSpace: UInt64] { get set }
    /// Loss recovery for sent packets.
    var recovery: QUICLossRecovery { get set }
    /// Stream admission, flow-control credit and stream lifetime.
    var ledger: QUICStreamLedger { get set }
    /// Whether each space owes the peer an ACK.
    var ackNeeded: [QUICPacketSpace: Bool] { get set }
    /// The largest packet number received in each space.
    var largestRecvPN: [QUICPacketSpace: UInt64] { get set }
    /// The peer's transport parameters, once the handshake delivered them.
    var peerTransportParameters: QUICTransportParameters? { get }
    /// CRYPTO data reassembly for each packet number space.
    var cryptoReassemblers: [QUICPacketSpace: QUICByteReassembler] { get set }
    /// The packet numbers received in each space, for duplicates and ACK ranges.
    var receivedPackets: [QUICPacketSpace: QUICReceivedPackets] { get set }
    /// When the 1-RTT ACK is due (RFC 9000 §13.2).
    var ackSchedule: QUICAckSchedule { get set }
    /// How many bytes were sent on each stream.
    var streamSendOffset: [QUICStreamID: UInt64] { get set }
    /// The channel of each tracked stream.
    var streamBoxes: [QUICStreamID: PortableQUICStream] { get set }
}

extension PortableQUICSendState {
    /// Seals `frames` into the next 1-RTT packet; loss recovery tracks it when `tracking` is not empty.
    public mutating func sealApplication(
        _ frames: [QUICFrame],
        tracking retransmittable: [QUICFrame],
        protector: QUICPacketProtection
    ) throws(QUICProtocolError) -> [UInt8] {
        // Two protocol properties cannot be borrowed inout at once. Swap them out rather than copy
        // them, so each stays uniquely referenced and is mutated in place, not duplicated.
        var packetNumbers: [QUICPacketSpace: UInt64] = [:]
        var lossRecovery = QUICLossRecovery()
        swap(&packetNumbers, &nextPN)
        swap(&lossRecovery, &recovery)
        defer {
            swap(&packetNumbers, &nextPN)
            swap(&lossRecovery, &recovery)
        }
        return try QUICPacketCodec.sealApplication(
            frames,
            tracking: retransmittable,
            dcid: peerConnectionID,
            keyPhase: sendKeyPhase,
            protector: protector,
            packetNumbers: &packetNumbers,
            recovery: &lossRecovery
        )
    }

    /// Records FIN or RESET_STREAM sent on `sid` and drops the stream if it is now finished.
    public mutating func finishSending(_ sid: QUICStreamID) {
        ledger.finishSending(sid)
        forgetFreedStreams()
    }

    /// Drops the channel and send offset of every stream the ledger freed.
    public mutating func forgetFreedStreams() {
        for sid in ledger.takeFreed() {
            streamBoxes[sid] = nil
            streamSendOffset[sid] = nil
        }
    }

    /// Records packet `number` of `space`; `false` means a duplicate, not to be processed (§12.3).
    public mutating func recordReceived(
        _ number: UInt64,
        in space: QUICPacketSpace,
        frames: [QUICFrame]
    ) -> Bool {
        var record = receivedPackets.removeValue(forKey: space) ?? QUICReceivedPackets()
        defer { receivedPackets[space] = record }
        let previousLargest = record.largest
        guard record.insert(number) else {
            return false
        }
        largestRecvPN[space] = record.largest
        let eliciting = frames.contains(where: \.isAckEliciting)
        if eliciting { ackNeeded[space] = true }
        if space == .application {
            ackSchedule.received(
                isAckEliciting: eliciting,
                inOrder: previousLargest.map { number == $0 + 1 } ?? true,
                isLargest: previousLargest.map { number > $0 } ?? true,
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
            ? ackSchedule.delayField(at: .now, exponent: Self.ackDelayExponent) : 0
        guard let ack = receivedPackets[space]?.ackFrame(delay: delay) else {
            return nil
        }
        ackNeeded[space] = false
        if space == .application { ackSchedule.acknowledged() }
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
        let control = ledger.takeControlFrames()
        let ack = control.isEmpty ? takeAckIfDue(for: .application) : takeAck(for: .application)
        let frames = control + (ack.map { [$0] } ?? [])
        guard !frames.isEmpty else {
            return nil
        }
        return try sealApplication(frames, tracking: control, protector: protector)
    }

    /// The ACK `space` owes if it must go now; a 1-RTT ACK may wait for its deadline (§13.2.1).
    public mutating func takeAckIfDue(for space: QUICPacketSpace) -> QUICFrame? {
        guard space != .application || ackSchedule.isDue(at: .now) else {
            return nil
        }
        return takeAck(for: space)
    }

    /// The ACK `space` owes, if one is owed (RFC 9000 §13.2.1).
    public mutating func takeAck(for space: QUICPacketSpace) -> QUICFrame? {
        guard ackNeeded[space] == true else {
            return nil
        }
        return ack(for: space)
    }

    /// Seals one chunk of stream data; the last chunk also carries pending credit frames.
    mutating func sealStreamChunk(
        _ chunk: [UInt8],
        on sid: QUICStreamID,
        fin: Bool,
        isLast: Bool
    ) throws -> [UInt8] {
        guard !closed, let protector = applicationSend else {
            throw TransportError.closed
        }
        let offset = streamSendOffset[sid] ?? 0
        streamSendOffset[sid] = offset + UInt64(chunk.count)
        var frames: [QUICFrame] = [
            .stream(id: sid.rawValue, offset: offset, fin: fin && isLast, data: chunk)
        ]
        if fin, isLast { finishSending(sid) }
        if isLast { frames += ledger.takeControlFrames() }
        if let ack = takeAck(for: .application) { frames.append(ack) }
        return try sealApplication(frames, tracking: frames, protector: protector)
    }

    /// Buffers CRYPTO data of `space` and returns what is now contiguous for TLS (RFC 9000 §7.5).
    public mutating func acceptCrypto(
        offset: UInt64,
        data: [UInt8],
        in space: QUICPacketSpace
    ) throws(QUICProtocolError) -> [UInt8] {
        var reassembler = cryptoReassemblers[space] ?? .crypto()
        defer { cryptoReassemblers[space] = reassembler }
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
        let exponent = peerTransportParameters?.ackDelayExponent ?? 3
        let delay =
            space == .application
            ? QUICLossRecovery.ackDelay(field: delayField, exponent: exponent) : .zero
        return
            try recovery.validatedAck(
                space: space,
                largest: largest,
                delay: delay,
                firstRange: firstRange,
                extraRanges: extra,
                sentUpTo: nextPN[space] ?? 0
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
                case .stream, .resetStream, .stopSending, .maxStreamData:
                    if let delivery = try applyStreamFrame(frame, makeStream: makeStream) {
                        batch.deliveries.append(delivery)
                    }
                case .maxStreams(let bidirectional, let maximum):
                    batch.streamGrants.append((bidirectional, maximum))
                case .pathChallenge(let payload):
                    batch.pathChallenges.append(payload)
                case .newToken, .handshakeDone:
                    // §19.7, §19.20: only a server sends these.
                    guard role == .client else {
                        throw .transport(.protocolViolation, "server-only frame from a client")
                    }
                case .connectionClose(_, let code, _, let reason):
                    throw .connectionClosed(errorCode: code, reason: reason)
                default:
                    break
            }
        }
        return batch
    }

    /// Applies a frame about one stream; returns what to hand its reader, if anything.
    private mutating func applyStreamFrame(
        _ frame: QUICFrame,
        makeStream: (QUICStreamID) -> PortableQUICStream
    ) throws(QUICProtocolError) -> PortableQUICDelivery? {
        switch frame {
            case .stream(let rawID, let offset, let fin, let data):
                return try acceptStream(
                    id: QUICStreamID(rawID),
                    offset: offset,
                    fin: fin,
                    data: data,
                    makeStream: makeStream
                )
            case .resetStream(let rawID, let code, let finalSize):
                let stream = try acceptReset(id: QUICStreamID(rawID), finalSize: finalSize)
                return stream.map { .reset($0, code: code) }
            case .stopSending(let rawID, _), .maxStreamData(let rawID, _):
                // §19.5, §19.10: only meaningful on a stream this endpoint can send on.
                try ledger.requireSendSide(QUICStreamID(rawID))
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
        makeStream: (QUICStreamID) -> PortableQUICStream
    ) throws(QUICProtocolError) -> PortableQUICDelivery? {
        let reception = try ledger.receiveStream(id: sid, offset: offset, fin: fin, data: data)
        guard case .accepted(let isNew, let ready, let reachedFin) = reception else {
            return nil
        }
        if isNew { streamBoxes[sid] = makeStream(sid) }
        defer { forgetFreedStreams() }
        return streamBoxes[sid]
            .map {
                PortableQUICDelivery(stream: $0, isNew: isNew, bytes: ready, fin: reachedFin)
            }
    }

    /// Applies a RESET_STREAM frame and returns the channel to fail, if the stream was tracked.
    public mutating func acceptReset(
        id sid: QUICStreamID,
        finalSize: UInt64
    ) throws(QUICProtocolError) -> PortableQUICStream? {
        guard try ledger.receiveReset(id: sid, finalSize: finalSize) == .reset else {
            return nil
        }
        defer { forgetFreedStreams() }
        return streamBoxes[sid]
    }

    /// Seals `close` into one packet per space the peer may be able to read (RFC 9000 §10.2.3).
    ///
    /// Before the handshake completes that is Initial and Handshake as well as 1-RTT, since the
    /// peer may not yet hold later keys; afterwards only 1-RTT.
    public mutating func sealClose(_ close: QUICFrame) -> [[UInt8]] {
        var packets: [[UInt8]] = []
        if !handshakeComplete {
            packets += sealLongHeader([close.sendable(in: .initial)], in: .initial)
            packets += sealLongHeader([close.sendable(in: .handshake)], in: .handshake)
        }
        if let protector = applicationSend,
            let packet = try? sealApplication([close], tracking: [], protector: protector)
        {
            packets.append(packet)
        }
        return packets
    }

    /// Seals one Initial or Handshake packet carrying `frames`, if that space has keys.
    ///
    /// Loss recovery tracks it when `tracking` is not empty; `minimumDatagramSize` pads it, as a
    /// client's ack-eliciting Initial must be (RFC 9000 §14.1).
    public mutating func sealLongHeader(
        _ frames: [QUICFrame],
        in space: QUICPacketSpace,
        tracking retransmittable: [QUICFrame] = [],
        minimumDatagramSize: Int = 0
    ) -> [[UInt8]] {
        let pn = nextPN[space] ?? 0
        let packet: [UInt8]?
        switch space {
            case .initial:
                packet = try? QUICPacketCodec.encodeInitial(
                    dcid: peerConnectionID,
                    scid: localConnectionID,
                    token: initialToken,
                    packetNumber: pn,
                    frames: frames,
                    protector: initialSend,
                    minimumDatagramSize: minimumDatagramSize
                )
            case .handshake:
                packet = handshakeSend.flatMap { keys in
                    try? QUICPacketCodec.encodeHandshake(
                        dcid: peerConnectionID,
                        scid: localConnectionID,
                        packetNumber: pn,
                        frames: frames,
                        protector: keys
                    )
                }
            case .application:
                packet = nil
        }
        guard let packet else {
            return []
        }
        nextPN[space] = pn + 1
        if !retransmittable.isEmpty {
            recovery.onPacketSent(
                space: space,
                packetNumber: pn,
                bytes: packet.count,
                ackEliciting: true,
                frames: retransmittable
            )
        }
        return [packet]
    }

    /// Seals what a loss detection timeout asks for (RFC 9002 §6.2.4).
    ///
    /// Lost 1-RTT frames go one per packet, since lost STREAM frames may each fill one; a probe's
    /// frames came from one packet and go out in one.
    public mutating func sealLossRecovery(
        _ timeout: QUICLossTimeout,
        clientInitialPadding: Int
    ) -> [[UInt8]] {
        let payload = timeout.payload
        guard !payload.isEmpty, !closed else {
            return []
        }
        guard timeout.space == .application else {
            let padding = timeout.space == .initial ? clientInitialPadding : 0
            return sealLongHeader(
                payload,
                in: timeout.space,
                tracking: payload,
                minimumDatagramSize: padding
            )
        }
        guard let protector = applicationSend else {
            return []
        }
        let packets = timeout.isProbe ? [payload] : payload.map { [$0] }
        return packets.compactMap { try? sealApplication($0, tracking: $0, protector: protector) }
    }

    /// Seals a RESET_STREAM for `sid`, tracked by loss recovery so it is delivered reliably.
    mutating func sealReset(_ sid: QUICStreamID, errorCode: UInt64) -> [UInt8]? {
        guard !closed, let protector = applicationSend else {
            return nil
        }
        let reset = QUICFrame.resetStream(
            streamID: sid.rawValue,
            errorCode: errorCode,
            finalSize: streamSendOffset[sid] ?? 0
        )
        finishSending(sid)
        // RFC 9000 §13.3: RESET_STREAM is retransmitted until acknowledged.
        return try? sealApplication([reset], tracking: [reset], protector: protector)
    }
}
