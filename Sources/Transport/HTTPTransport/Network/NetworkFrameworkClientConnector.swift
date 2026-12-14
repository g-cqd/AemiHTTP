//
//  NetworkFrameworkClientConnector.swift
//  HTTPTransport
//
//  Outbound TLS through Network.framework (ADR 0012): the platform's TLS 1.2
//  and 1.3, session resumption, and SecTrust evaluation (Keychain and MDM roots, certificate
//  transparency, revocation, missing-intermediate fetching) for the HTTP client on Apple
//  platforms. Explicit anchors pin trust to exactly those roots, through a verify block.
//
//  The client's address policy survives the change of stack: with a filter, the host is resolved
//  and filtered first, and each permitted address is dialed as an IP endpoint with SNI and host
//  verification still naming the host, so no address the filter refused is ever contacted.
//

#if canImport(Network) && canImport(Security)

    internal import Foundation
    internal import Network
    internal import Security
    internal import Synchronization

    /// Dials TLS connections with Network.framework, for the HTTP client on Apple platforms.
    public enum NetworkFrameworkClientConnector {
        /// What a TLS dial negotiates and checks.
        public struct TLSOptions: Sendable {
            /// The name sent as SNI and verified against the certificate.
            public var serverName: String
            /// ALPN offers, most preferred first (RFC 7301).
            public var applicationProtocols: [String]
            /// The only roots trusted, as DER; `nil` trusts the platform's (SecTrust defaults).
            public var pinnedRootsDER: [[UInt8]]?
            /// The lowest TLS version accepted.
            public var minimumVersion: TLSVersion

            /// Options for `serverName` offering `applicationProtocols`.
            public init(
                serverName: String,
                applicationProtocols: [String],
                pinnedRootsDER: [[UInt8]]?,
                minimumVersion: TLSVersion
            ) {
                self.serverName = serverName
                self.applicationProtocols = applicationProtocols
                self.pinnedRootsDER = pinnedRootsDER
                self.minimumVersion = minimumVersion
            }
        }

        private static let queue = DispatchQueue(
            label: "http.client.network-framework",
            attributes: .concurrent
        )

        /// Connects to `host:port` over TLS, the race and the handshake bounded by the caller's task.
        ///
        /// With an `addressFilter`, only the addresses it permits are dialed (RFC 8305 race over
        /// them); without one, Network.framework resolves and races itself.
        public static func connect(
            host: String,
            port: UInt16,
            tls: TLSOptions,
            addressFilter: (@Sendable (IPAddress) -> Bool)? = nil,
            proxy: ProxyHop? = nil
        ) async throws -> NetworkFrameworkConnection {
            guard let addressFilter else {
                let endpoint = NWEndpoint.hostPort(host: .init(host), port: endpointPort(port))
                return try await dial(endpoint, tls: tls, proxy: proxy)
            }
            let candidates = try await TCPClientConnector.permittedCandidates(
                host: host,
                port: port,
                addressFilter: addressFilter
            )
            let addresses = candidates.compactMap(\.ip)
            return try await ConnectionRace.run(
                attempts: min(addresses.count, 6),
                delay: .milliseconds(250),
                clock: ContinuousClock(),
                attempt: { rank in
                    let endpoint = NWEndpoint.hostPort(
                        host: .init(addresses[rank].canonicalText),
                        port: Self.endpointPort(port)
                    )
                    return try await dial(endpoint, tls: tls, proxy: proxy)
                },
                discard: { $0.cancel() }
            )
        }

        /// A privacy context whose only route is `proxy`; failover to a direct connection stays off.
        private static func privacyContext(
            routingThrough proxy: ProxyHop
        ) -> NWParameters.PrivacyContext {
            let endpoint = NWEndpoint.hostPort(
                host: .init(proxy.host),
                port: endpointPort(proxy.port)
            )
            var configuration =
                switch proxy.kind {
                    case .http:
                        ProxyConfiguration(httpCONNECTProxy: endpoint)
                    case .socks5:
                        ProxyConfiguration(socksv5Proxy: endpoint)
                }
            if let user = proxy.username {
                configuration.applyCredential(username: user, password: proxy.password ?? "")
            }
            configuration.allowFailover = false
            let context = NWParameters.PrivacyContext(description: "HTTP client proxy")
            context.proxyConfigurations = [configuration]
            return context
        }

        private static func endpointPort(_ value: UInt16) -> NWEndpoint.Port {
            NWEndpoint.Port(rawValue: value) ?? .https
        }

        private enum DialOutcome {
            case ready
            case failure(any Error)
        }

        private static func dial(
            _ endpoint: NWEndpoint,
            tls: TLSOptions,
            proxy: ProxyHop?
        ) async throws -> NetworkFrameworkConnection {
            let parameters = NWParameters(tls: options(tls), tcp: NWProtocolTCP.Options())
            // A proxy is the client's decision (its proxy configuration), never an implicit one.
            parameters.preferNoProxies = true
            if let proxy {
                parameters.setPrivacyContext(privacyContext(routingThrough: proxy))
            }
            let connection = NWConnection(to: endpoint, using: parameters)
            let settled = Mutex(false)
            return try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { continuation in
                    connection.stateUpdateHandler = { state in
                        guard let outcome = Self.outcome(of: state),
                            Self.settleOnce(settled)
                        else {
                            return
                        }
                        // Clear the dial handler BEFORE constructing `NetworkFrameworkConnection`
                        // so its post-ready `.failed` state handler is never overwritten.
                        connection.stateUpdateHandler = nil
                        switch outcome {
                            case .ready:
                                let ready = NetworkFrameworkConnection(
                                    id: TCPClientConnector.nextConnectionID(),
                                    connection: connection,
                                    negotiatedApplicationProtocol:
                                        NetworkFrameworkTLS.negotiatedApplicationProtocol(
                                            of: connection
                                        ),
                                    isSecure: true
                                )
                                continuation.resume(returning: ready)
                            case .failure(let error):
                                connection.cancel()
                                continuation.resume(throwing: error)
                        }
                    }
                    connection.start(queue: queue)
                }
            } onCancel: {
                connection.cancel()
            }
        }

        /// Whether this call is the first to settle the dial: a state after `.ready` or a failure
        /// (a later `.cancelled`) must not resume the continuation a second time.
        private static func settleOnce(_ settled: borrowing Mutex<Bool>) -> Bool {
            settled.withLock { done in
                defer { done = true }
                return !done
            }
        }

        /// The dial's result once `state` settles it, or `nil` while it is still in progress.
        private static func outcome(of state: NWConnection.State) -> DialOutcome? {
            switch state {
                case .ready:
                    return .ready
                case .failed(let error):
                    return .failure(failure(error))
                case .waiting(let error):
                    // Waiting means the path or the peer refused; a client does not wait for it.
                    return .failure(failure(error))
                case .cancelled:
                    return .failure(CancellationError())
                default:
                    return nil
            }
        }

        private static func failure(_ error: NWError) -> TransportError {
            if case .tls(let status) = error {
                return .tlsHandshakeFailed("\(error) (OSStatus \(status))")
            }
            return .ioFailed("\(error)")
        }

        private static func options(_ tls: TLSOptions) -> NWProtocolTLS.Options {
            let options = NWProtocolTLS.Options()
            let security = options.securityProtocolOptions
            unsafe sec_protocol_options_set_tls_server_name(security, tls.serverName)
            sec_protocol_options_set_min_tls_protocol_version(
                security,
                tls.minimumVersion == .tlsV12 ? .TLSv12 : .TLSv13
            )
            sec_protocol_options_set_max_tls_protocol_version(security, .TLSv13)
            for proto in tls.applicationProtocols {
                proto.withCString {
                    unsafe sec_protocol_options_add_tls_application_protocol(security, $0)
                }
            }
            if let roots = tls.pinnedRootsDER {
                NetworkFrameworkTLS.pinServerTrust(
                    security,
                    serverName: tls.serverName,
                    rootsDER: roots
                )
            }
            return options
        }
    }

#endif
