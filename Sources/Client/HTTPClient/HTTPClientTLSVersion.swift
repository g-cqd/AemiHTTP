//
//  HTTPClientTLSVersion.swift
//  HTTPClient
//
//  The TLS versions an HTTPClient accepts and reports (ADR 0012).
//

internal import HTTPTransport

/// A TLS version, as an ``HTTPClient`` accepts and reports it.
public enum HTTPClientTLSVersion: Sendable, Equatable, Comparable {
    /// TLS 1.2 (RFC 5246), with the platform stack only.
    case tls12
    /// TLS 1.3 (RFC 8446).
    case tls13

    /// The client's name for a version the transport negotiated.
    init(_ version: TLSVersion) {
        switch version {
            case .tlsV12:
                self = .tls12
            case .tlsV13:
                self = .tls13
        }
    }
}
