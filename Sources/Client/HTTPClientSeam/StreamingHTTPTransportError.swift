/// Errors raised while reading a ``StreamingHTTPResponse``.
public enum StreamingHTTPTransportError: Error, Sendable, Equatable {
    case failed(String)
    case bodyTooLarge(limit: Int)
}
