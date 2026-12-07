//
//  QUICPacketCodec+Application.swift
//  HTTPQUIC
//
//  Sealing one 1-RTT packet for either role: take the next application packet number, protect the
//  frames, and register the packet with loss recovery when it carries frames that must be
//  retransmitted if lost (RFC 9000 §13.3, RFC 9002 §2).
//

extension QUICPacketCodec {
    /// Seals `frames` into the next 1-RTT packet; loss recovery tracks it when `tracking` is not empty.
    public static func sealApplication(
        _ frames: [QUICFrame],
        tracking retransmittable: [QUICFrame],
        dcid: [UInt8],
        keyPhase: Bool,
        protector: QUICPacketProtection,
        packetNumbers: inout [QUICPacketSpace: UInt64],
        recovery: inout QUICLossRecovery
    ) throws(QUICProtocolError) -> [UInt8] {
        let pn = packetNumbers[.application] ?? 0
        packetNumbers[.application] = pn + 1
        let encoded = try encodeShortHeader(
            dcid: dcid,
            packetNumber: pn,
            keyPhase: keyPhase,
            frames: frames,
            protector: protector
        )
        if !retransmittable.isEmpty {
            recovery.onPacketSent(
                space: .application,
                packetNumber: pn,
                bytes: encoded.count,
                ackEliciting: true,
                frames: retransmittable
            )
        }
        return encoded
    }
}
