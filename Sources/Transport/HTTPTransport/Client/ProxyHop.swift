//
//  ProxyHop.swift
//  HTTPTransport
//
//  The proxy one outbound connection passes through: an HTTP proxy reached with CONNECT
//  (RFC 9110 §9.3.6), or a SOCKS5 proxy (RFC 1928, username/password per RFC 1929).
//

/// A proxy an outbound connection passes through.
public struct ProxyHop: Sendable, Equatable {
    /// How the proxy is spoken to.
    public enum Kind: Sendable, Equatable {
        /// An HTTP proxy: `CONNECT` for tunnels, absolute-form requests for `http` (RFC 9112 §3.2.2).
        case http
        /// A SOCKS5 proxy (RFC 1928).
        case socks5
    }

    /// How the proxy is spoken to.
    public var kind: Kind
    /// The proxy's host name or IP literal.
    public var host: String
    /// The proxy's port.
    public var port: UInt16
    /// The proxy's user name, sent with ``password`` (HTTP Basic, RFC 7617; SOCKS5, RFC 1929).
    public var username: String?
    /// The proxy's password.
    public var password: String?

    /// A proxy at `host:port`, with credentials when it asks for them.
    public init(
        kind: Kind,
        host: String,
        port: UInt16,
        username: String? = nil,
        password: String? = nil
    ) {
        self.kind = kind
        self.host = host
        self.port = port
        self.username = username
        self.password = password
    }
}
