/// The RFC 9000 §20.1 transport error codes this stack raises against a misbehaving peer.
internal import Contracts

/// RFC 9000 §20.1 QUIC transport error codes.
@Proof(.realizes, .smt2("quic_aead_limits_and_key_update"))
public enum QUICTransportErrorCode: UInt64, Sendable, Equatable {
    /// A local limit or failure that no more specific code describes.
    case internalError = 0x01
    /// The server refused to accept a new connection (RFC 9000 §5.2.2).
    case connectionRefused = 0x02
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
    /// The peer's transport parameters are malformed, invalid or misplaced (RFC 9000 §7.4).
    case transportParameter = 0x08
    /// The peer violated the protocol in a way no more specific code covers.
    case protocolViolation = 0x0A
    /// The client's Initial carried a Retry token the server cannot accept (RFC 9000 §8.1.3).
    case invalidToken = 0x0B
    /// The peer sent more CRYPTO data than the receiver buffers (RFC 9000 §7.5).
    case cryptoBufferExceeded = 0x0D
    /// The connection reached the RFC 9001 §6.6 AEAD confidentiality or integrity limit (RFC 9000 §20.1).
    case aeadLimitReached = 0x0F
}
