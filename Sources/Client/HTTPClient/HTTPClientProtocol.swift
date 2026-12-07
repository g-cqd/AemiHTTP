internal import HTTP1

/// Wire protocol preference for ``HTTPClient`` connections.
public enum HTTPClientProtocol: String, Sendable, Equatable, Hashable {
    /// HTTP/1.1 (RFC 9112) over TCP / TLS 1.3.
    // swift-format-ignore: AlwaysUseLowerCamelCase
    case http1_1 = "http/1.1"
    /// HTTP/2 (RFC 9113) negotiated via TLS ALPN `"h2"`.
    case http2 = "h2"
    /// HTTP/3 (RFC 9114) over QUIC (`ALPN "h3"`).
    case http3 = "h3"

    /// The protocol a response head's version names: HTTP/3, HTTP/2, else HTTP/1.x.
    init(_ version: HTTPVersion) {
        switch version.major {
            case 3:
                self = .http3
            case 2:
                self = .http2
            default:
                self = .http1_1
        }
    }
}
