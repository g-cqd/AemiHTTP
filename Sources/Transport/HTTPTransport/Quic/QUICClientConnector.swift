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

#if canImport(Network)
    internal import Network

    /// Apple `Network.framework` outbound QUIC client connector (RFC 9000 / RFC 9001).
    public struct NetworkQUICClientDialer: QUICClientDialer {
        public init() {}

        public func connect(
            host: String,
            port: UInt16,
            alpnProtocols: [String] = ["h3"]
        ) async throws -> any QUICConnection {
            guard let nwPort = NWEndpoint.Port(rawValue: port) else {
                throw TransportError.ioFailed("invalid QUIC port \(port)")
            }
            if #available(macOS 26, iOS 26, *) {
                let quicOptions = Network.QUIC(alpn: alpnProtocols)
                let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(host), port: nwPort)
                let conn = Network.NetworkConnection(to: endpoint) {
                    quicOptions
                }
                let peer = TransportAddress(host: host, port: port)
                return ModernQUICConnection(
                    connection: conn,
                    peer: peer,
                    negotiatedApplicationProtocol: alpnProtocols.first
                )
            }
            throw TransportError.unsupported(
                "QUIC client requires macOS 26+ NetworkConnection<QUIC> or Linux portable QUIC"
            )
        }
    }
#endif
