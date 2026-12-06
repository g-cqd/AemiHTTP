/// A decoded QUIC packet extracted from a UDP datagram.
public enum QUICDecodedPacket: Sendable, Equatable {
    case initial(
        dcid: [UInt8], scid: [UInt8], token: [UInt8], packetNumber: UInt64, frames: [QUICFrame])
    case handshake(dcid: [UInt8], scid: [UInt8], packetNumber: UInt64, frames: [QUICFrame])
    case shortHeader(packetNumber: UInt64, keyPhase: Bool, frames: [QUICFrame])
    case retry(dcid: [UInt8], scid: [UInt8], token: [UInt8], rawPacket: [UInt8])
}
