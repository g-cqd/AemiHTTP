//
//  NetworkQUICClientDialer.swift
//  HTTPTransport
//
//  Outbound QUIC through Apple's Network.framework (RFC 9000 / RFC 9001). The dial completes the
//  handshake before it returns, so a refused certificate is a TLS failure rather than a request that
//  times out later; explicit trust anchors pin the server's certificate to those roots (ADR 0012).
//

#if canImport(Network)
    internal import Network
    internal import Synchronization

    /// Apple `Network.framework` outbound QUIC client connector (RFC 9000 / RFC 9001).
    public struct NetworkQUICClientDialer: QUICClientDialer {
        /// The only roots trusted, as DER; `nil` trusts the system's.
        private let pinnedRootsDER: [[UInt8]]?

        /// Creates a dialer trusting the system roots, or only `pinnedRootsDER` when given.
        public init(pinnedRootsDER: [[UInt8]]? = nil) {
            self.pinnedRootsDER = pinnedRootsDER
        }

        /// Opens a QUIC connection to `host:port` using Apple `Network.framework`, once its
        /// handshake has completed.
        public func connect(
            host: String,
            port: UInt16,
            alpnProtocols: [String] = ["h3"]
        ) async throws -> any QUICConnection {
            guard let nwPort = NWEndpoint.Port(rawValue: port) else {
                throw TransportError.ioFailed("invalid QUIC port \(port)")
            }
            guard #available(macOS 26, iOS 26, *) else {
                throw TransportError.unsupported(
                    "QUIC client requires macOS 26+ NetworkConnection<QUIC> or Linux portable QUIC"
                )
            }
            var quicOptions = Network.QUIC(alpn: alpnProtocols)
            if let pinnedRootsDER {
                let trust = PinnedServerTrust(serverName: host, rootsDER: pinnedRootsDER)
                quicOptions = quicOptions.tls.certificateValidator { _, presented in
                    trust.accepts(presented)
                }
            }
            let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(host), port: nwPort)
            let connection = Network.NetworkConnection(to: endpoint) {
                quicOptions
            }
            try await Self.ready(connection)
            let quicConnection = ModernQUICConnection(
                connection: connection,
                peer: TransportAddress(host: host, port: port),
                negotiatedApplicationProtocol: alpnProtocols.first
            )
            quicConnection.startServing()
            return quicConnection
        }

        /// Starts `connection` and waits for its handshake: ready, or the failure that ended it.
        @available(macOS 26, iOS 26, *)
        private static func ready(
            _ connection: Network.NetworkConnection<Network.QUIC>
        ) async throws {
            let settled = Mutex(false)
            try await withCheckedThrowingContinuation {
                (continuation: CheckedContinuation<Void, any Error>) in
                connection.onStateUpdate { _, state in
                    let outcome: Result<Void, TransportError>?
                    switch state {
                        case .ready:
                            outcome = .success(())
                        case .failed(let error), .waiting(let error):
                            // Waiting means the path or the peer refused; a client does not wait.
                            outcome = .failure(Self.failure(error))
                        case .cancelled:
                            outcome = .failure(.closed)
                        default:
                            outcome = nil
                    }
                    guard let outcome,
                        settled.withLock({ done in
                            defer { done = true }
                            return !done
                        })
                    else {
                        return
                    }
                    continuation.resume(with: outcome)
                }
                _ = connection.start()
            }
        }

        private static func failure(_ error: NWError) -> TransportError {
            if case .tls(let status) = error {
                return .tlsHandshakeFailed("\(error) (OSStatus \(status))")
            }
            return .ioFailed("QUIC: \(error)")
        }
    }
#endif
