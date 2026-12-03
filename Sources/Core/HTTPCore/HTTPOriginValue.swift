//
//  HTTPOriginValue.swift
//  HTTPCore
//
//  RFC 6454 §6.2 — strongly-typed Web Origin (`scheme "://" host [ ":" port ]`). Replaces raw
//  string origin lists in CORS and CSRF configurations with normalized, validated values.
//

/// A validated RFC 6454 HTTP/HTTPS Web Origin (`https://app.example:8443`).
public struct HTTPOriginValue: Sendable, Hashable, CustomStringConvertible {
    /// Lowercased scheme (`"http"` or `"https"`).
    public let scheme: String
    /// Lowercased host (or bracketed IPv6 literal).
    public let host: String
    /// Explicit non-default port, or `nil` when omitted / default for the scheme.
    public let port: UInt16?

    /// Serialized RFC 6454 origin string.
    public var description: String {
        if let port {
            return "\(scheme)://\(host):\(port)"
        }
        return "\(scheme)://\(host)"
    }

    /// Creates a normalized origin, dropping default ports (80 for http, 443 for https).
    public init?(scheme: String, host: String, port: UInt16? = nil) {
        let lowScheme = scheme.lowercased()
        guard lowScheme == "http" || lowScheme == "https", !host.isEmpty else {
            return nil
        }
        let lowHost = host.lowercased()
        let isDefault = (lowScheme == "http" && port == 80) || (lowScheme == "https" && port == 443)
        self.scheme = lowScheme
        self.host = lowHost
        self.port = isDefault ? nil : port
    }

    /// Parses an `Origin` header value (e.g. `"https://app.example"`).
    public init?(parsing raw: String) {
        let utf8 = raw.utf8
        guard let colon = utf8.firstIndex(of: UInt8(ascii: ":")) else {
            return nil
        }
        let s1 = utf8.index(after: colon)
        guard s1 < utf8.endIndex, utf8[s1] == UInt8(ascii: "/") else {
            return nil
        }
        let s2 = utf8.index(after: s1)
        guard s2 < utf8.endIndex, utf8[s2] == UInt8(ascii: "/") else {
            return nil
        }
        let scheme = String(raw[..<colon])
        let rest = raw[utf8.index(after: s2)...]
        guard !rest.isEmpty, !rest.contains("/"), !rest.contains("?"), !rest.contains("#") else {
            return nil
        }
        if rest.hasPrefix("[") {
            guard let close = rest.firstIndex(of: "]") else {
                return nil
            }
            let host = String(rest[...close])
            let tail = rest[rest.index(after: close)...]
            if tail.isEmpty {
                self.init(scheme: scheme, host: host, port: nil)
            }
            else if tail.first == ":", let parsedPort = UInt16(tail.dropFirst()) {
                self.init(scheme: scheme, host: host, port: parsedPort)
            }
            else {
                return nil
            }
            return
        }
        if let portColon = rest.lastIndex(of: ":") {
            guard let parsedPort = UInt16(rest[rest.index(after: portColon)...]) else {
                return nil
            }
            self.init(scheme: scheme, host: String(rest[..<portColon]), port: parsedPort)
        }
        else {
            self.init(scheme: scheme, host: String(rest), port: nil)
        }
    }
}
