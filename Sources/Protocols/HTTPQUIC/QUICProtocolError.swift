/// Errors raised by QUIC packet protection or framing.
public enum QUICProtocolError: Error, Sendable, Equatable {
    case decryptionFailed
    case malformedPacket(String)
    case malformedFrame(String)
    case handshakeFailed(String)
    case connectionClosed(errorCode: UInt64, reason: String)
    case timedOut
    case ioFailed(String)
    /// The peer broke a transport rule; the connection closes with `code` (RFC 9000 §20.1).
    case transport(QUICTransportErrorCode, String)
}
