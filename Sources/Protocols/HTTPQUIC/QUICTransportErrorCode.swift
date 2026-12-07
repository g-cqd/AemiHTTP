/// The RFC 9000 §20.1 transport error codes this stack raises against a misbehaving peer.
public enum QUICTransportErrorCode: UInt64, Sendable, Equatable {
    /// The peer sent more data than the advertised flow-control limit allows.
    case flowControl = 0x03
    /// The peer opened a stream beyond the advertised stream count.
    case streamLimit = 0x04
    /// The peer sent a frame for a stream in a state that does not permit it.
    case streamState = 0x05
    /// The peer changed a stream's final size or sent data past it.
    case finalSize = 0x06
    /// The peer sent a frame whose fields cannot be valid, such as an offset past 2^62 - 1.
    case frameEncoding = 0x07
    /// The peer violated the protocol in a way no more specific code covers.
    case protocolViolation = 0x0A
}
