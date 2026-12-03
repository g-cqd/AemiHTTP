//
//  ProxyUpstream.swift
//  HTTPProxy
//
//  Identifies a backend origin that ``ReverseProxyResponder`` forwards traffic to.
//

/// A backend HTTP/HTTPS origin served by ``ReverseProxyResponder``.
public struct ProxyUpstream: Sendable, Hashable {
    /// `"http"` or `"https"`.
    public let scheme: String
    /// Backend hostname or numeric IP literal.
    public let host: String
    /// Backend TCP port.
    public let port: UInt16
    /// Optional path prefix prepended before the forwarded path (e.g. `"/v1"`).
    public let pathPrefix: String

    /// The `host[:port]` authority value for the upstream `Host` header.
    public var authority: String {
        let isDefaultPort = (scheme == "http" && port == 80) || (scheme == "https" && port == 443)
        let formattedHost = host.contains(":") && !host.hasPrefix("[") ? "[\(host)]" : host
        return isDefaultPort ? formattedHost : "\(formattedHost):\(port)"
    }

    /// Creates an upstream target.
    public init(scheme: String = "http", host: String, port: UInt16, pathPrefix: String = "") {
        self.scheme = scheme.lowercased()
        self.host = host
        self.port = port
        self.pathPrefix = pathPrefix
    }
}
