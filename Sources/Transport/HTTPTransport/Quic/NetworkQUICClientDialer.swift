//
//  NetworkQUICClientDialer.swift
//  HTTPTransport
//

#if canImport(Network)
    internal import Network

    /// Apple `Network.framework` outbound QUIC client connector (RFC 9000 / RFC 9001).
    public struct NetworkQUICClientDialer: QUICClientDialer {
        /// Creates a `Network.framework`-backed QUIC client dialer.
        public init() {
            // Stateless dialer.
        }

        /// Opens a QUIC connection to `host:port` using Apple `Network.framework`.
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
