//
//  QUICClientConnector.swift
//  HTTPTransport
//
//  Outbound QUIC client connector seam (RFC 9000 / RFC 9001, ALPN `"h3"`).
//  On Apple platforms (`#if canImport(Network)`), dials via `NetworkConnection<QUIC>` (macOS 26+).
//  On Linux, plugs into the portable QUIC engine (Stage 3).
//

/// Dials outbound QUIC connections (ALPN `"h3"` by default) for ``HTTPClient`` HTTP/3 support.
public protocol QUICClientDialer: Sendable {
    /// Connects to `host:port` over QUIC with `alpnProtocols` and returns a ready ``QUICConnection``.
    func connect(
        host: String,
        port: UInt16,
        alpnProtocols: [String]
    ) async throws -> any QUICConnection
}
