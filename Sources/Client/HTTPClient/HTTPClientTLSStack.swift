//
//  HTTPClientTLSStack.swift
//  HTTPClient
//
//  Which TLS implementation carries an HTTPClient's `https` over TCP (ADR 0012).
//

/// The TLS implementation behind the HTTP/1.1 and HTTP/2 connections of an ``HTTPClient``.
public enum HTTPClientTLSStack: Sendable, Equatable {
    /// Network.framework on Apple platforms: TLS 1.2 and 1.3, session resumption, and SecTrust
    /// evaluation (Keychain and MDM roots, certificate transparency, revocation, intermediate
    /// fetching). Unavailable elsewhere, where it falls back to ``portable``.
    case platform
    /// The package's own TLS 1.3 client, validated by swift-certificates against
    /// ``HTTPClientConfiguration/trustAnchors`` or the platform PEM bundle.
    case portable

    /// ``platform`` where Network.framework exists, ``portable`` elsewhere.
    public static var platformDefault: Self {
        #if canImport(Network) && canImport(Security)
            .platform
        #else
            .portable
        #endif
    }
}
