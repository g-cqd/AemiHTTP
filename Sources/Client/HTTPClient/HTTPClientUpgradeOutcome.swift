//
//  HTTPClientUpgradeOutcome.swift
//  HTTPClient
//
//  ADR 0020: outcome of ``HTTPClient/openRawUpgrade(_:)``.
//

public import HTTPCore

/// Outcome of ``HTTPClient/openRawUpgrade(_:)``.
public enum HTTPClientUpgradeOutcome: Sendable {
    /// Upstream answered `101 Switching Protocols` and handed off the upgraded raw byte stream.
    case upgraded(HTTPClientRawUpgrade)
    /// Upstream answered with a non-101 HTTP response (for example, `401`, `403`, or `404`).
    case rejected(HTTPResponse, [UInt8])
}
