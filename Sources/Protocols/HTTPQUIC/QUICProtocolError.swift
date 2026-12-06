/// Errors raised by QUIC packet protection or framing.
public enum QUICProtocolError: Error, Sendable, Equatable {
    case decryptionFailed
    case malformedPacket(String)
    case malformedFrame(String)
    case handshakeFailed(String)
    case connectionClosed(errorCode: UInt64, reason: String)
    case timedOut
    case ioFailed(String)
}
