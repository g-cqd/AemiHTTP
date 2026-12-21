//
//  HTTPClientConfiguration.swift
//  HTTPClient
//
//  The outbound policy of an ``HTTPClient``: identity, connection pooling, deadlines, body bounds,
//  content codings, redirect policy, and the TLS trust anchors server certificates chain to.
//

public import HTTPTLS
public import HTTPTransport

/// The outbound policy of an ``HTTPClient``.
public struct HTTPClientConfiguration: Sendable {
    /// Sent as `User-Agent` unless the request carries one, or `nil` to omit the header.
    public var userAgent: String? = "AemiHTTP"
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
    /// The longest a streamed response (``HTTPClient/withResponse(_:body:_:)``) may go without
    /// delivering anything: its head once the request is sent, then each body chunk.
    ///
    /// Exceeding it throws ``HTTPClientError/timedOut`` and closes the stream. `nil`, the default,
    /// waits as long as the server keeps the stream open, which a long-lived event stream needs.
    public var streamIdleTimeout: Duration?
    /// Upper bound on the response body, both on the wire and after content decoding.
    public var maxResponseBodyBytes: Int = 64 * 1_024 * 1_024
    /// Optional upper bound on decompressed/wire expansion ratio when `automaticDecompression` is on
    /// (CWE-409).
    ///
    /// Defaults to `4_096` (permitting highly-compressible legitimate zstd/brotli text responses
    /// while blocking extreme multi-megabyte decompression bombs); set a tighter value (e.g. `100`)
    /// for untrusted endpoints or `nil` to rely on `maxResponseBodyBytes` alone.
    public var maxDecompressionRatio: Int? = 4_096
    /// Advertise and decode `zstd` / `gzip` / `deflate` (and `br` where available) content codings.
    public var automaticDecompression = true
    /// Optional resolved-IP filter enforced inside `TCPClientConnector` right before `connect(2)`
    /// (SSRF / DNS-rebinding defense — CWE-918). `nil` allows any resolved IP; set e.g.
    /// `{ !IPPrefixSet.nonGloballyRoutable.contains($0) }` for untrusted URLs.
    public var connectAddressFilter: (@Sendable (IPAddress) -> Bool)?
    /// Static connect-address overrides (`--resolve`-style) mapping `"host:port"` (checked first,
    /// ASCII case-insensitive) or `"host"` to an IP literal or dial target.
    ///
    /// Dials the mapped address while keeping the logical hostname for TLS SNI, certificate SAN
    /// verification, the HTTP `Host` header, and TLS session cache keys — useful for shadow
    /// proxies where `/etc/hosts` redirects the public hostname locally.
    public var resolveOverrides: [String: String] = [:]

    /// Resolves the dial host for `host:port` using `overrides`, falling back to `host`.
    public static func resolveConnectHost(
        host: String,
        port: UInt16,
        overrides: [String: String]
    ) -> String {
        guard !overrides.isEmpty else {
            return host
        }
        let lowerHost = host.lowercased()
        let hostPort = "\(lowerHost):\(port)"
        if let exact = overrides[hostPort] {
            return exact
        }
        if let wildcard = overrides[lowerHost] {
            return wildcard
        }
        for (key, value) in overrides {
            let lowered = key.lowercased()
            if lowered == hostPort {
                return value
            }
        }
        for (key, value) in overrides where key.lowercased() == lowerHost {
            return value
        }
        return host
    }
    /// How each origin's connections reach it: directly (the default) or through a proxy.
    ///
    /// HTTP/3 does not go through a proxy: an origin with one uses HTTP/2 or HTTP/1.1. With a
    /// ``connectAddressFilter``, the target is resolved and vetted locally and the proxy is given
    /// the address; the proxy itself is the caller's choice and is dialed as configured.
    public var proxy: HTTPClientProxyPolicy = .direct
    /// Maximum redirects followed for `GET` / `HEAD` (`0` disables following).
    public var maxRedirects: Int = 5
    /// Approves each redirect target (`scheme`, `host`, `port`); default refuses HTTPS → HTTP downgrades.
    public var redirectFilter:
        @Sendable (_ scheme: String, _ host: String, _ port: UInt16) -> Bool = {
            scheme, _, _ in scheme == "https"
        }
    /// Trust anchors server certificates must chain to, and the only ones trusted. `nil` trusts the
    /// platform: SecTrust's evaluation on Apple platforms (with ``tlsStack`` `.platform`), the
    /// platform PEM bundle elsewhere.
    public var trustAnchors: TLSTrustAnchors?
    /// Which TLS implementation carries `https` over TCP.
    ///
    /// On Apple platforms the default is ``HTTPClientTLSStack/platform``; elsewhere only
    /// ``HTTPClientTLSStack/portable`` exists.
    public var tlsStack: HTTPClientTLSStack = .platformDefault
    /// The lowest TLS version accepted.
    ///
    /// The ``HTTPClientTLSStack/portable`` stack speaks TLS 1.3 only, whatever this says; TLS 1.2
    /// servers are reachable with the platform stack.
    public var minimumTLSVersion: HTTPClientTLSVersion = .tls12
    /// When `true`, only post-quantum hybrid key exchange is offered and accepted; classical-only
    /// servers fail the handshake.
    ///
    /// Requires ``HTTPClientTLSStack/portable`` (and ``PortableQUICClientDialer`` for HTTP/3):
    /// Network.framework does not expose key-exchange group selection, so pairing `true` with the
    /// platform stack or with Network.framework's QUIC dialer fails with
    /// ``HTTPClientError/tlsFailed(_:)`` rather than silently negotiating a classical group.
    public var postQuantumOnly = false
    /// Outbound middlewares executed outermost-first around every buffered `execute` call.
    public var middleware: [any HTTPClientMiddleware] = []
    /// Preferred HTTP wire protocols in order of preference.
    ///
    /// The default is HTTP/2 over TLS ALPN, falling back transparently to HTTP/1.1. Add `.http3`
    /// to enable HTTP/3 over QUIC.
    public var preferredProtocols: [HTTPClientProtocol] = [.http2, .http1_1]
    /// How long a request waits for a first HTTP/3 connection to an origin before it goes over TCP.
    ///
    /// The QUIC dial carries on, and later requests use it once it is ready, so a network that
    /// drops UDP costs one delay, not a failed request. The default is RFC 8305's recommended
    /// connection attempt delay. Ignored when HTTP/3 is the only protocol in ``preferredProtocols``.
    public var http3FallbackDelay: Duration = .milliseconds(250)
    /// Optional QUIC client dialer used when `.http3` is in ``preferredProtocols``.
    ///
    /// Defaults to ``PortableQUICClientDialer`` on all platforms (ADR 0019) when `nil` and `.http3`
    /// is enabled, enforcing ``connectAddressFilter`` and ``postQuantumOnly``. On Apple platforms,
    /// ``NetworkQUICClientDialer`` or any custom ``QUICClientDialer`` may still be injected here.
    public var quicDialer: (any QUICClientDialer)?

    /// Creates the default configuration.
    public init() {
        // Every policy has a property default above.
    }
}
