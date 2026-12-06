/// QUIC packet encryption level / number space (RFC 9000 §12.3).
public enum QUICPacketSpace: Int, Sendable, Equatable, Hashable {
    case initial = 0
    case handshake = 1
    case application = 2
}
