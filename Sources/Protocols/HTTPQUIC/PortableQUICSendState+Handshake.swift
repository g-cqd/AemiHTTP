internal import Contracts
public import Crypto
internal import HTTPConcurrency
public import HTTPTLS

//
//  PortableQUICSendState+Handshake.swift
//  HTTPQUIC
//
//  The long-header side of a portable QUIC connection: installing the keys TLS derives (RFC 9001
//  §5), sealing handshake flights and closes into Initial and Handshake packets, and the tracking
//  that lets loss recovery resend them (RFC 9002 §6.2).
//

/// The traffic secrets TLS derives for one QUIC encryption level (RFC 9001 §5.1).
public typealias TLSQUICSecrets = (
    suite: TLSCipherSuite, client: SymmetricKey, server: SymmetricKey
)

extension PortableQUICSendState {
    /// Installs the Handshake and 1-RTT packet protection TLS derived (RFC 9001 §5), once each.
    ///
    /// An endpoint sends with its own role's secret and receives with its peer's.
    public mutating func installKeys(
        handshake: TLSQUICSecrets?,
        application: TLSQUICSecrets?,
        role: QUICEndpointRole
    ) {
        if let handshake, handshakeSend == nil {
            (handshakeSend, handshakeReceive) = Self.protections(handshake, role: role)
        }
        if let application, applicationSend == nil {
            let (send, receive) = Self.protections(application, role: role)
            applicationSend = send
            applicationReceive = receive
            applicationReceiveNext = receive.updatedKeyPhase()
        }
    }

    /// The send and receive protection of `secrets` for an endpoint of `role`.
    private static func protections(
        _ secrets: TLSQUICSecrets,
        role: QUICEndpointRole
    ) -> (send: QUICPacketProtection, receive: QUICPacketProtection) {
        let (send, receive) =
            role == .client ? (secrets.client, secrets.server) : (secrets.server, secrets.client)
        return (
            QUICPacketProtection(suite: secrets.suite, trafficSecret: send),
            QUICPacketProtection(suite: secrets.suite, trafficSecret: receive)
        )
    }

    /// The largest CRYPTO payload per packet, so a handshake datagram fits a 1,280-byte path MTU.
    static var maximumCryptoChunk: Int { 1_150 }

    /// Seals TLS handshake flights (RFC 9001 §4) into CRYPTO packets tracked by loss recovery, so a
    /// lost flight is resent (RFC 9002 §6.2).
    ///
    /// `level` is the TLS encryption level: 0 for Initial, 2 for Handshake. The first packet of
    /// each space carries the ACK that space owes; `clientInitialPadding` pads a client's Initial
    /// packets (RFC 9000 §14.1).
    public mutating func sealCryptoFlights(
        _ flights: [(level: Int, bytes: [UInt8])],
        clientInitialPadding: Int
    ) -> [[UInt8]] {
        var packets: [[UInt8]] = []
        for flight in flights {
            let space: QUICPacketSpace = flight.level == 0 ? .initial : .handshake
            guard space == .initial || handshakeSend != nil else {
                continue
            }
            var start = 0
            while start < flight.bytes.count {
                let end = min(start + Self.maximumCryptoChunk, flight.bytes.count)
                let offset = transport.cryptoSendOffset[space] ?? 0
                transport.cryptoSendOffset[space] = offset + UInt64(end - start)
                let chunk = Array(flight.bytes[start ..< end])
                let crypto = QUICFrame.crypto(offset: offset, data: chunk)
                let ack = start == 0 ? ack(for: space) : nil
                packets += sealLongHeader(
                    (ack.map { [$0] } ?? []) + [crypto],
                    in: space,
                    tracking: [crypto],
                    minimumDatagramSize: space == .initial ? clientInitialPadding : 0
                )
                start = end
            }
        }
        return packets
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
        let pn = transport.nextPN[space] ?? 0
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
        transport.nextPN[space] = pn + 1
        if !retransmittable.isEmpty {
            noteAckElicitingSent()
            transport.recovery.onPacketSent(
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
    /// Lost frames go one per packet, since lost STREAM or CRYPTO frames may each fill one; a
    /// probe's frames came from one packet and go out in one.
    public mutating func sealLossRecovery(
        _ timeout: QUICLossTimeout,
        clientInitialPadding: Int
    ) -> [[UInt8]] {
        let payload = timeout.payload
        guard !payload.isEmpty, !closed else {
            return []
        }
        let groups = timeout.isProbe ? [payload] : payload.map { [$0] }
        guard timeout.space == .application else {
            let padding = timeout.space == .initial ? clientInitialPadding : 0
            return groups.flatMap { frames in
                sealLongHeader(
                    frames,
                    in: timeout.space,
                    tracking: frames,
                    minimumDatagramSize: padding
                )
            }
        }
        guard let protector = applicationSend else {
            return []
        }
        return groups.compactMap { try? sealApplication($0, tracking: $0, protector: protector) }
    }

    /// Enforces RFC 9001 §6.6 confidentiality limit (triggering proactive Key Update) and RFC 9000
    /// §12.3 62-bit packet number bound before sealing a 1-RTT packet.
    @Proof(.realizes, .smt2("quic_aead_limits_and_key_update!step_seal"))
    mutating func prepareApplicationSendProtector(
        _ protector: QUICPacketProtection
    ) throws(QUICProtocolError) -> QUICPacketProtection {
        var activeProtector = protector
        if transport.applicationPacketsEncrypted >= activeProtector.confidentialityLimit {
            activeProtector = activeProtector.updatedKeyPhase()
            applicationSend = activeProtector
            sendKeyPhase.toggle()
            transport.applicationPacketsEncrypted = 0
        }
        guard (transport.nextPN[.application] ?? 0) <= QUICPacketProtection.maxPacketNumber else {
            throw .transport(
                .aeadLimitReached,
                "1-RTT packet number space exhausted (RFC 9000 §12.3)"
            )
        }
        return activeProtector
    }

    /// Applies control/path/server-only frames while charging the RFC 9000 §21.4 flood budget.
    mutating func applyControlFrame(
        _ frame: QUICFrame,
        role: QUICEndpointRole,
        batch: inout PortableQUICFrameBatch
    ) throws(QUICProtocolError) {
        switch frame {
            case .ping, .newConnectionID, .retireConnectionID:
                try chargeControlFrameFloodBudget()
            case .pathChallenge(let payload):
                try chargeControlFrameFloodBudget()
                batch.pathChallenges.append(payload)
            case .newToken, .handshakeDone:
                try chargeControlFrameFloodBudget()
                try applyServerOnlyFrame(frame, role: role)
            default:
                break
        }
    }

    /// Charges one cheap QUIC control frame against the rolling flood budget (RFC 9000 §21.4 /
    /// §21.11), closing with `PROTOCOL_VIOLATION` when a peer floods control frames.
    mutating func chargeControlFrameFloodBudget() throws(QUICProtocolError) {
        guard transport.controlFrameBudget.charge(at: transport.clock()) else {
            throw .transport(
                .protocolViolation,
                "excessive QUIC control-plane frames (RFC 9000 §21.4)"
            )
        }
    }

    /// Records `count` failed 1-RTT AEAD packet authentication attempts and closes the connection
    /// with `AEAD_LIMIT_REACHED` (`0x0f`) once the RFC 9001 §6.6 integrity limit is reached.
    @Proof(.realizes, .smt2("quic_aead_limits_and_key_update!step_fail"))
    public mutating func recordDecryptionFailures(
        _ count: UInt64,
        suite: TLSCipherSuite
    ) throws(QUICProtocolError) {
        guard count > 0 else {
            return
        }
        let (updated, overflow) = transport.failedDecryptions.addingReportingOverflow(count)
        transport.failedDecryptions = overflow ? UInt64.max : updated
        if transport.failedDecryptions >= QUICPacketProtection.integrityLimit(for: suite) {
            throw .transport(
                .aeadLimitReached,
                "AEAD decryption failure limit reached (RFC 9001 §6.6)"
            )
        }
    }
}
