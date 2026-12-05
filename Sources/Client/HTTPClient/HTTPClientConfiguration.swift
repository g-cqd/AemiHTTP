//
//  HTTPClientConfiguration.swift
//  HTTPClient
//
//  The outbound policy of an ``HTTPClient``: identity, connection pooling, deadlines, body bounds,
//  content codings, redirect policy, and the TLS trust anchors server certificates chain to.
//

public import HTTPTLS
public import HTTPTransport

/// Wire protocol preference for ``HTTPClient`` connections.
public enum HTTPClientProtocol: String, Sendable, Equatable, Hashable {
    /// HTTP/1.1 (RFC 9112) over TCP / TLS 1.3.
    case http1_1 = "http/1.1"
    /// HTTP/2 (RFC 9113) negotiated via TLS ALPN `"h2"`.
    case http2 = "h2"
    /// HTTP/3 (RFC 9114) over QUIC (`ALPN "h3"`).
    case http3 = "h3"
}

/// The outbound policy of an ``HTTPClient``.
public struct HTTPClientConfiguration: Sendable {
    /// Sent as `User-Agent` unless the request carries one.
    public var userAgent: String = "g-cqd-HTTP"
    /// Maximum simultaneously open connections per origin (`scheme://host:port`); further requests
    /// wait for a free connection (HTTP/1.1 carries one exchange per connection at a time).
    public var maxConnectionsPerHost: Int = 16
    /// Maximum idle keep-alive connections retained per origin.
    public var maxIdleConnectionsPerHost: Int = 16
    /// How long an idle keep-alive connection may be reused.
    public var idleTimeout: Duration = .seconds(30)
    /// Deadline for resolve + TCP connect + TLS handshake.
    public var connectTimeout: Duration = .seconds(15)
    /// Deadline for one whole exchange (connect, request, response head and body).
    public var requestTimeout: Duration = .seconds(60)
    /// Upper bound on the response body, both on the wire and after content decoding.
    public var maxResponseBodyBytes: Int = 64 * 1_024 * 1_024
    /// Optional upper bound on decompressed/wire expansion ratio when `automaticDecompression` is on
    /// (CWE-409). `nil` relies on `maxResponseBodyBytes` alone; set a positive integer (e.g. `100`)
    /// when fetching untrusted URLs.
    public var maxDecompressionRatio: Int?
    /// Advertise and decode `zstd` / `gzip` / `deflate` (and `br` where available) content codings.
    public var automaticDecompression = true
    /// Optional resolved-IP filter enforced inside `TCPClientConnector` right before `connect(2)`
    /// (SSRF / DNS-rebinding defense — CWE-918). `nil` allows any resolved IP; set e.g.
    /// `{ !IPPrefixSet.nonGloballyRoutable.contains($0) }` for untrusted URLs.
    public var connectAddressFilter: (@Sendable (IPAddress) -> Bool)?
    /// Maximum redirects followed for `GET` / `HEAD` (`0` disables following).
    public var maxRedirects: Int = 5
    /// Approves each redirect target (`scheme`, `host`, `port`); default refuses HTTPS → HTTP downgrades.
    public var redirectFilter:
        @Sendable (_ scheme: String, _ host: String, _ port: UInt16) -> Bool = {
            scheme, _, _ in scheme == "https"
        }
    /// Trust anchors server certificates must chain to; `nil` loads the platform PEM bundle once.
    public var trustAnchors: TLSTrustAnchors?
    /// Outbound middlewares executed outermost-first around every buffered `execute` call.
    public var middleware: [any HTTPClientMiddleware] = []
    /// Preferred HTTP wire protocols in order of preference (default: HTTP/2 over TLS ALPN,
    /// falling back transparently to HTTP/1.1). Add `.http3` to enable HTTP/3 over QUIC.
    public var preferredProtocols: [HTTPClientProtocol] = [.http2, .http1_1]
    /// Optional QUIC client dialer used when `.http3` is in ``preferredProtocols``.
    /// On Apple platforms (`macOS 26+`), defaults to ``NetworkQUICClientDialer`` when `nil` and
    /// `.http3` is enabled; custom or portable Linux QUIC dialers may also be injected here.
    public var quicDialer: (any QUICClientDialer)?

    /// Creates the default configuration.
    public init() {
        // Every policy has a property default above.
    }
}
