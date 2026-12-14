//
//  HTTPClientConnection.swift
//  HTTPClient
//
//  One outbound HTTP/1.1 connection: a ``TransportConnection`` from ``TCPClientConnector``, optionally
//  wrapped in the sans-I/O ``TLSClientConnection`` (TLS 1.3, ALPN `http/1.1`). Carries one exchange
//  at a time (the pool guarantees exclusivity); `plaintext` buffers decrypted octets read past the
//  current message so a pipelined tail is never lost.
//

internal import HTTP1
internal import HTTPCore
internal import HTTPTLS
internal import HTTPTLSRSA
internal import HTTPTransport

/// One outbound HTTP/1.1 connection, used by one exchange at a time.
actor HTTPClientConnection {
    let origin: HTTPOrigin
    private let transport: any TransportConnection
    private var tls: TLSClientConnection?
    private let usesTLS: Bool
    private var tlsWaiters: [CheckedContinuation<Void, Never>] = []
    private var sendBusy = false
    private var sendWaiters: [CheckedContinuation<Void, Never>] = []
    /// Decrypted (or cleartext) inbound octets not yet consumed by the message parser.
    private(set) var plaintext: [UInt8] = []
    /// The peer sent EOF / `close_notify`.
    private(set) var reachedEOF = false
    /// Whether this connection may carry another exchange.
    var isReusable = true
    /// Exchanges completed on this connection (0 for a fresh dial).
    var completedExchanges = 0
    /// Negotiated TLS ALPN protocol (`"h2"`, `"http/1.1"`, or `nil`).
    private(set) var negotiatedALPN: String?
    /// The TLS version this connection negotiated; `nil` over cleartext.
    nonisolated let tlsVersion: HTTPClientTLSVersion?

    private static let readChunk = 64 * 1_024

    init(
        origin: HTTPOrigin,
        transport: any TransportConnection,
        tls: TLSClientConnection? = nil,
        platformTLSVersion: HTTPClientTLSVersion? = nil
    ) {
        self.origin = origin
        self.transport = transport
        self.tls = tls
        self.usesTLS = tls != nil
        // A transport that encrypts itself (Network.framework) reports its own ALPN and version;
        // the portable client speaks TLS 1.3 only.
        self.negotiatedALPN = transport.negotiatedApplicationProtocol
        self.tlsVersion = tls != nil ? .tls13 : platformTLSVersion
    }

    /// Dials `origin` and, for `https`, completes the TLS handshake (SNI + certificate + SAN check):
    /// through Network.framework with the platform stack, else the portable TLS 1.3 client.
    static func open(
        origin: HTTPOrigin,
        tls: HTTPClientTLSSettings,
        alpnProtocols: [String] = ["h2", "http/1.1"],
        addressFilter: (@Sendable (IPAddress) -> Bool)? = nil,
        proxy: ProxyHop? = nil,
        connectHost: String? = nil
    ) async throws -> HTTPClientConnection {
        let dialHost = connectHost ?? origin.host
        #if canImport(Network) && canImport(Security)
            if origin.isSecure, tls.stack == .platform {
                if tls.postQuantumOnly {
                    throw HTTPClientError.tlsFailed(
                        "postQuantumOnly requires tlsStack = .portable; "
                            + "Network.framework does not expose key-exchange group selection"
                    )
                }
                return try await openPlatform(
                    origin: origin,
                    dialHost: dialHost,
                    tls: tls,
                    alpnProtocols: alpnProtocols,
                    addressFilter: addressFilter,
                    proxy: proxy
                )
            }
        #endif
        let anchors = origin.isSecure ? tls.anchors ?? TLSTrustAnchors.platform : nil
        let transport: any TransportConnection
        do {
            transport = try await dialTCP(
                origin,
                dialHost: dialHost,
                addressFilter: addressFilter,
                proxy: proxy
            )
        }
        catch let error as CancellationError {
            throw error
        }
        catch {
            throw HTTPClientError.connectFailed("\(origin): \(error)")
        }
        guard origin.isSecure else {
            return HTTPClientConnection(origin: origin, transport: transport, tls: nil)
        }
        guard let anchors else {
            await transport.close()
            throw HTTPClientError.tlsFailed("no trust anchors available")
        }
        var configuration = TLSClientConfiguration(serverName: origin.host, trustRootsDER: [])
        configuration.postQuantumOnly = tls.postQuantumOnly
        configuration.alpnProtocols = alpnProtocols
        configuration.certificateVerifier = TLSRSACertificateVerifier()
        // One host name may front several TLS servers: tickets are kept per host and port.
        configuration.sessionCache = tls.sessionCache
        configuration.sessionCacheKey = origin.hostHeader
        let connection = HTTPClientConnection(
            origin: origin,
            transport: transport,
            tls: TLSClientConnection(configuration: configuration, anchors: anchors)
        )
        do {
            try await connection.handshake()
        }
        catch {
            await connection.close()
            throw error
        }
        return connection
    }

    /// Whether requests to `origin` go to `proxy` in absolute-form, not through a tunnel.
    ///
    /// That is `http` through an HTTP proxy (RFC 9112 §3.2.2), unless an address filter needs the
    /// target vetted, which only a tunnel to the vetted address allows.
    static func usesAbsoluteForm(
        _ origin: HTTPOrigin,
        via proxy: ProxyHop?,
        addressFilter: (@Sendable (IPAddress) -> Bool)?
    ) -> Bool {
        guard let proxy, proxy.kind == .http, !origin.isSecure, addressFilter == nil else {
            return false
        }
        return true
    }

    /// A TCP connection carrying the bytes of `origin`.
    ///
    /// It goes to the origin, through a tunnel, or to an HTTP proxy taking absolute-form requests.
    private static func dialTCP(
        _ origin: HTTPOrigin,
        dialHost: String,
        addressFilter: (@Sendable (IPAddress) -> Bool)?,
        proxy: ProxyHop?
    ) async throws -> any TransportConnection {
        guard let proxy else {
            return try await TCPClientConnector.connect(
                host: dialHost,
                port: origin.port,
                addressFilter: addressFilter
            )
        }
        if usesAbsoluteForm(origin, via: proxy, addressFilter: addressFilter) {
            return try await ProxyClientConnector.connectToProxy(proxy)
        }
        return try await ProxyClientConnector.connect(
            host: dialHost,
            port: origin.port,
            via: proxy,
            addressFilter: addressFilter
        )
    }

    #if canImport(Network) && canImport(Security)
        private static func openPlatform(
            origin: HTTPOrigin,
            dialHost: String,
            tls: HTTPClientTLSSettings,
            alpnProtocols: [String],
            addressFilter: (@Sendable (IPAddress) -> Bool)?,
            proxy: ProxyHop?
        ) async throws -> HTTPClientConnection {
            let options = NetworkFrameworkClientConnector.TLSOptions(
                serverName: origin.host,
                applicationProtocols: alpnProtocols,
                pinnedRootsDER: tls.anchors?.rootsDER,
                minimumVersion: tls.minimumVersion == .tls12 ? .tlsV12 : .tlsV13
            )
            do {
                let transport = try await NetworkFrameworkClientConnector.connect(
                    host: dialHost,
                    port: origin.port,
                    tls: options,
                    addressFilter: addressFilter,
                    proxy: proxy
                )
                let version = transport.negotiatedTLSVersion.map(HTTPClientTLSVersion.init)
                return HTTPClientConnection(
                    origin: origin,
                    transport: transport,
                    tls: nil,
                    platformTLSVersion: version
                )
            }
            catch let error as CancellationError {
                throw error
            }
            catch TransportError.tlsHandshakeFailed(let reason) {
                throw HTTPClientError.tlsFailed("\(origin.host): \(reason)")
            }
            catch {
                throw HTTPClientError.connectFailed("\(origin): \(error)")
            }
        }
    #endif

    private func handshake() async throws {
        guard var session = tls else {
            return
        }
        tls = nil
        defer { tls = session }
        do {
            try session.start()
            try await transport.send(session.outboundBytes())
            var completed = false
            while !completed {
                guard let bytes = try await transport.receive(maxLength: Self.readChunk) else {
                    throw HTTPClientError.tlsFailed("connection closed during handshake")
                }
                for event in try await session.receive(bytes) {
                    switch event {
                        case .handshakeCompleted(let params):
                            negotiatedALPN = params.alpnProtocol
                            completed = true
                        case .applicationData(let data):
                            if plaintext.isEmpty {
                                plaintext = data
                            }
                            else {
                                plaintext.append(contentsOf: data)
                            }
                        case .peerClosed:
                            reachedEOF = true
                    }
                }
                let flight = session.outboundBytes()
                if !flight.isEmpty {
                    try await transport.send(flight)
                }
            }
        }
        catch let error as TLSHandshakeError {
            throw HTTPClientError.tlsFailed("\(origin.host): \(error)")
        }
    }

    /// Serializes wire writes so encrypted TLS 1.3 records always leave the socket in strict
    /// sequence-number order, even under concurrent HTTP/2 stream multiplexing.
    private func sendOrdered(_ wire: [UInt8]) async throws {
        while sendBusy {
            await withCheckedContinuation { sendWaiters.append($0) }
        }
        sendBusy = true
        defer {
            sendBusy = false
            if !sendWaiters.isEmpty { sendWaiters.removeFirst().resume() }
        }
        try await transport.send(wire)
    }

    private func checkoutTLS() async -> TLSClientConnection? {
        guard usesTLS else {
            return nil
        }
        while tls == nil {
            await withCheckedContinuation { tlsWaiters.append($0) }
        }
        let session = tls
        tls = nil
        return session
    }

    private func returnTLS(_ session: TLSClientConnection) {
        tls = session
        if !tlsWaiters.isEmpty { tlsWaiters.removeFirst().resume() }
    }

    /// Sends `bytes` (encrypting them on TLS connections in strict sequence-number order).
    func write(_ bytes: [UInt8]) async throws {
        do {
            if usesTLS {
                while sendBusy {
                    await withCheckedContinuation { sendWaiters.append($0) }
                }
                sendBusy = true
                defer {
                    sendBusy = false
                    if !sendWaiters.isEmpty { sendWaiters.removeFirst().resume() }
                }
                guard var session = await checkoutTLS() else {
                    throw HTTPClientError.connectionClosed
                }
                let wire: [UInt8]
                do {
                    try session.send(applicationData: bytes)
                    wire = session.outboundBytes()
                }
                catch {
                    returnTLS(session)
                    throw error
                }
                returnTLS(session)
                if !wire.isEmpty {
                    try await transport.send(wire)
                }
            }
            else {
                try await sendOrdered(bytes)
            }
        }
        catch let error as CancellationError {
            isReusable = false
            throw error
        }
        catch {
            isReusable = false
            throw HTTPClientError.connectionClosed
        }
    }

    /// Reads at least one more octet into ``plaintext``; returns `false` at EOF.
    // swiftlint:disable:next cyclomatic_complexity
    func readMore() async throws -> Bool {
        while !reachedEOF {
            let received: [UInt8]?
            do {
                received = try await transport.receive(maxLength: Self.readChunk)
            }
            catch let error as CancellationError {
                throw error
            }
            catch {
                isReusable = false
                throw HTTPClientError.connectionClosed
            }
            guard let bytes = received else {
                reachedEOF = true
                break
            }
            guard usesTLS else {
                if plaintext.isEmpty {
                    plaintext = bytes
                }
                else {
                    plaintext.append(contentsOf: bytes)
                }
                return true
            }
            guard var session = await checkoutTLS() else {
                isReusable = false
                return false
            }
            let before = plaintext.count
            do {
                for event in try await session.receive(bytes) {
                    switch event {
                        case .applicationData(let data):
                            if plaintext.isEmpty {
                                plaintext = data
                            }
                            else {
                                plaintext.append(contentsOf: data)
                            }
                        case .peerClosed:
                            reachedEOF = true
                        case .handshakeCompleted:
                            break
                    }
                }
            }
            catch {
                returnTLS(session)
                isReusable = false
                throw HTTPClientError.tlsFailed("\(origin.host): \(error)")
            }
            let flight = session.outboundBytes()  // KeyUpdate responses
            returnTLS(session)
            if !flight.isEmpty {
                try? await sendOrdered(flight)
            }
            if plaintext.count > before {
                return true
            }
        }
        isReusable = false
        return false
    }

    /// Reads the next raw plaintext chunk from an upgraded connection (`nil` at EOF).
    func readRawChunk() async throws -> [UInt8]? {
        if !plaintext.isEmpty {
            return drainPlaintext()
        }
        guard try await readMore() else {
            return nil
        }
        return drainPlaintext()
    }

    /// Hands off all buffered plaintext octets (used when upgrading a fresh TLS connection to HTTP/2).
    func drainPlaintext() -> [UInt8] {
        var out: [UInt8] = []
        swap(&out, &plaintext)
        return out
    }

    /// Drops the first `count` buffered octets (a consumed message).
    func consume(_ count: Int) {
        plaintext.removeFirst(min(count, plaintext.count))
    }

    /// Sends `close_notify` (TLS) and closes the transport.
    func close() async {
        isReusable = false
        if var session = tls {
            session.close()
            tls = session
            try? await transport.send(session.outboundBytes())
        }
        await transport.close()
    }

    /// Aborts in-flight I/O immediately (cancellation / deadline).
    nonisolated func abort() {
        transport.cancel()
    }

    /// Marks the connection non-reusable (used when a streaming download exits early before EOF).
    func markUnreusable() {
        isReusable = false
    }
}
