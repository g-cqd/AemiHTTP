//
//  HTTPClientTLSVersion.swift
//  HTTPClient
//
//  The TLS version floor of an HTTPClient (ADR 0012).
//

/// The lowest TLS version an ``HTTPClient`` accepts.
public enum HTTPClientTLSVersion: Sendable, Equatable, Comparable {
    /// TLS 1.2 (RFC 5246), with the platform stack only.
    case tls12
    /// TLS 1.3 (RFC 8446).
    case tls13
}
