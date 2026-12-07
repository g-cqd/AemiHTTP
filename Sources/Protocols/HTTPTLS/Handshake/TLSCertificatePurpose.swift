//
//  TLSCertificatePurpose.swift
//  HTTPTLS
//
//  What a validated certificate must be allowed to do (RFC 5280 §4.2.1.12 extended key usage).
//

/// The use a certificate chain is validated for (RFC 5280 §4.2.1.12).
public enum TLSCertificatePurpose: Sendable, Equatable {
    /// A TLS server's certificate (`id-kp-serverAuth`).
    case serverAuthentication
    /// A TLS client's certificate (`id-kp-clientAuth`).
    case clientAuthentication
}
