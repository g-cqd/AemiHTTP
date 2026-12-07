//
//  QUICFrame+PacketType.swift
//  HTTPQUIC
//
//  RFC 9000 §12.4 (Table 3): which frames each packet type may carry. Initial and Handshake keys
//  are derived from values an on-path observer sees, so anything those packets carry beyond the
//  handshake itself must be refused, not trusted.
//

extension QUICFrame {
    /// Whether this frame may appear in a packet of `space` (RFC 9000 §12.4).
    public func isPermitted(in space: QUICPacketSpace) -> Bool {
        guard space != .application else {
            return true
        }
        switch self {
            case .padding, .ping, .ack, .crypto:
                return true
            case .connectionClose(let isApplication, _, _, _):
                return !isApplication
            default:
                return false
        }
    }

    /// Whether receiving this frame obliges the receiver to acknowledge it (RFC 9000 §13.2).
    public var isAckEliciting: Bool {
        switch self {
            case .ack, .padding, .connectionClose:
                return false
            default:
                return true
        }
    }

    /// The PROTOCOL_VIOLATION for the first of `frames` that a `space` packet may not carry.
    public static func packetTypeViolation(
        in frames: [Self],
        space: QUICPacketSpace
    ) -> QUICProtocolError? {
        guard frames.allSatisfy({ $0.isPermitted(in: space) }) else {
            return .transport(.protocolViolation, "frame not allowed in this packet type")
        }
        return nil
    }
}
