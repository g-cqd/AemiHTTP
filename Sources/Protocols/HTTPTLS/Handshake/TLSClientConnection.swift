//
//  TLSClientConnection.swift
//  HTTPTLS
//
//  RFC 8446 §4 / §A.1 — the sans-I/O TLS 1.3 CLIENT connection, symmetrical to
//  ``TLSServerConnection``: octets in (`receive`), typed ``TLSClientEvent``s out, outbound
//  octets drained (`outboundBytes`). Validates the server's X.509 certificate chain and SAN
//  hostname via ``TLSX509ChainValidator`` (swift-certificates RFC 5280 + RFC 6125), verifies
//  the server's `CertificateVerify` signature (§4.4.3) and `Finished` HMAC (§4.4.4) before
//  releasing any application keys, and emits the client's `Finished` flight.
//

internal import Contracts
public import Crypto

/// A sans-I/O TLS 1.3 client connection (RFC 8446): records in, events out, one exit funnel.
public struct TLSClientConnection: Sendable {
    let configuration: TLSClientConfiguration
    let chainValidator: any TLSClientChainValidator
    var record = TLSRecordLayer()
    var coalescer: TLSHandshakeCoalescer
    var clientHello1Raw: [UInt8] = []
    var transcript: TLSTranscriptHash?
    var schedule: TLSKeySchedule?

    /// Current client handshake state (§A.1), mutated only through the formally verified transition funnel.
    public private(set) var state: TLSClientHandshakeState = .idle

    /// Advances the client handshake state along unauthenticated edges permitted by the generated
    /// RFC 8446 §A.1 automaton (`docs/formal/tls13_client_handshake.smt2`).
    ///
    /// Authenticated transitions (`.expectingServerCertificateVerify → .expectingServerFinished`
    /// and `→ .connected`) require consuming a cryptographic witness via
    /// ``advanceFromCertificateVerify(consuming:)`` or ``advanceToConnected(consuming:)``.
    ///
    @Proof(.establishes, .smt2("tls13_client_handshake!allowed_edge"))
    mutating func advanceState(to next: TLSClientHandshakeState) throws(TLSHandshakeError) {
        let requiresWitness =
            next == .connected
            || (state == .expectingServerCertificateVerify && next == .expectingServerFinished)
        guard !requiresWitness, state.canTransition(to: next) else {
            throw .illegalParameter("illegal TLS client handshake state transition")
        }
        state = next
    }

    /// Consumes a verified server `CertificateVerify` witness to advance to `.expectingServerFinished`.
    ///
    @Proof(.establishes, .smt2("tls13_client_handshake!s5"))
    mutating func advanceFromCertificateVerify(
        consuming _: consuming VerifiedPeerCertificateVerify
    ) throws(TLSHandshakeError) {
        guard state == .expectingServerCertificateVerify,
            state.canTransition(to: .expectingServerFinished)
        else {
            throw .illegalParameter("illegal TLS client CertificateVerify state transition")
        }
        state = .expectingServerFinished
    }

    /// Consumes a verified server `Finished` MAC witness to advance to `.connected`.
    ///
    @Proof(.establishes, .smt2("tls13_client_handshake!s6"))
    mutating func advanceToConnected(
        consuming _: consuming VerifiedFinishedMAC
    ) throws(TLSHandshakeError) {
        guard state == .expectingServerFinished, state.canTransition(to: .connected) else {
            throw .illegalParameter("illegal TLS client Finished state transition")
        }
        state = .connected
    }

    /// Transitions cleanly to `.closed` from any state (terminal absorption).
    @Proof(.establishes, .smt2("tls13_client_handshake!term_ok"))
    mutating func markClosed() {
        wipeOfferedKeys()
        state = .closed
    }
    /// Negotiated handshake parameters once `.connected`.
    public internal(set) var negotiated: TLSNegotiatedParameters?

    var clientRandom: [UInt8] = []
    var sessionID: [UInt8] = []
    var offeredKeys: [TLSNamedGroup: [UInt8]] = [:]
    var offeredGroups: [TLSNamedGroup] = []
    var selectedGroup: TLSNamedGroup = .x25519
    var selectedSuite: TLSCipherSuite?
    var selectedAlpn: String?
    var peerRecordSizeLimit: Int?
    /// Server's raw `quic_transport_parameters` (RFC 9001 §8.2) once EncryptedExtensions arrives.
    public internal(set) var peerQUICTransportParameters: [UInt8]?
    /// Outbound raw TLS handshake messages keyed by QUIC encryption level (`0=Initial`, `2=Handshake`).
    var quicOutboundFlights: [(level: Int, bytes: [UInt8])] = []
    /// Derived TLS 1.3 secrets for QUIC packet protection (RFC 9001 §5).
    public internal(set) var quicHandshakeSecrets:
        (suite: TLSCipherSuite, client: SymmetricKey, server: SymmetricKey)?
    /// Derived TLS 1.3 application-traffic secrets for QUIC 1-RTT packet protection (RFC 9001 §5).
    public internal(set) var quicApplicationSecrets:
        (suite: TLSCipherSuite, client: SymmetricKey, server: SymmetricKey)?
    var usedHelloRetry = false
    var serverRequestedClientCertificate = false
    /// The server's presented certificate chain, leaf first, DER-encoded.
    public var peerCertificateChainDER: [[UInt8]] { serverCertificateChain }
    var serverCertificateChain: [[UInt8]] = []
    var serverHandshakeSecret: SymmetricKey?
    var clientHandshakeSecret: SymmetricKey?
    var sentCompatibilityCCS = false
    var sentCloseNotify = false
    var keyUpdates = TLSKeyUpdateState()
    var deframer = TLSRecordDeframer()
    /// The cached ticket offered in this handshake's ClientHello, if any (§4.2.11).
    var offeredTicket: TLSClientSessionTicket?
    /// Whether the server accepted the offered PSK, so the handshake resumed (§2.2).
    var resumed = false
    /// `resumption_master_secret` (§7.1), from which each NewSessionTicket's PSK is derived.
    var resumptionMasterSecret: SymmetricKey?

    /// Creates a TLS 1.3 client connection, validating `configuration.trustRootsDER` upfront
    /// unless `configuration.serverChainValidator` is supplied.
    public init(
        configuration: TLSClientConfiguration
    ) throws(TLSX509ChainValidator.ConfigurationError) {
        if let custom = configuration.serverChainValidator {
            self.init(configuration: configuration, chainValidator: custom)
            return
        }
        try self.init(
            configuration: configuration,
            anchors: TLSTrustAnchors(rootsDER: configuration.trustRootsDER)
        )
    }

    /// Creates a TLS 1.3 client connection pinned to a shared, pre-decoded anchor set
    /// (`configuration.trustRootsDER` is ignored unless `configuration.serverChainValidator` is
    /// set).
    public init(configuration: TLSClientConfiguration, anchors: TLSTrustAnchors) {
        let validator: any TLSClientChainValidator =
            configuration.serverChainValidator
            ?? TLSX509ChainValidator(
                anchors: anchors,
                expectedHostname: configuration.serverName,
                requiredPurpose: .serverAuthentication
            )
        self.init(configuration: configuration, chainValidator: validator)
    }

    private init(
        configuration: TLSClientConfiguration,
        chainValidator: any TLSClientChainValidator
    ) {
        self.configuration = configuration
        self.chainValidator = chainValidator
        self.coalescer = TLSHandshakeCoalescer(
            maximumMessageLength: configuration.maxHandshakeMessageLength
        )
    }

    /// Emits `ClientHello` into the outbound buffer and transitions `.idle` → `.expectingServerHello`.
    public mutating func start() throws(TLSHandshakeError) {
        guard state == .idle else {
            throw .unexpectedMessage(.clientHello)
        }
        let activeGroups =
            TLSDefaults.activeGroups(
                from: configuration.groups, postQuantumOnly: configuration.postQuantumOnly
            )
            .filter(\.isImplemented)
        guard let initialGroup = activeGroups.first else {
            throw .negotiationFailed(
                configuration.postQuantumOnly
                    ? "post-quantum key exchange is unavailable on this runtime"
                    : "empty client configuration"
            )
        }
        guard !configuration.cipherSuites.isEmpty, !configuration.signatureSchemes.isEmpty else {
            throw .negotiationFailed("empty client configuration")
        }
        clientRandom = configuration.entropy.serverRandom()
        sessionID =
            (configuration.middleboxCompatibilityMode
                && configuration.quicTransportParameters == nil)
            ? configuration.entropy.serverRandom() : []
        // Offer the primary group plus a classical fallback share when the primary is a hybrid
        // post-quantum group (matches Chrome/Safari/Firefox/Go: 1-RTT against both PQC and
        // classical-only TLS 1.3 servers with zero HRR penalty).
        offeredGroups = [initialGroup]
        if initialGroup.isPostQuantumHybrid,
            let classical = activeGroups.first(where: { !$0.isPostQuantumHybrid })
        {
            offeredGroups.append(classical)
        }
        offeredKeys.removeAll(keepingCapacity: true)
        for group in offeredGroups {
            offeredKeys[group] = configuration.entropy.ephemeralPrivateKey(for: group)
        }
        takeSessionTicket()
        let hello = try clientHello(cookie: nil)
        clientHello1Raw = hello
        if configuration.quicTransportParameters != nil {
            quicOutboundFlights.append((level: 0, bytes: hello))
        }
        else {
            try emit(handshake: hello)
        }
        try advanceState(to: .expectingServerHello)
    }

    /// Drains every queued outbound wire record.
    public mutating func outboundBytes() -> [UInt8] {
        record.outboundBytes()
    }

    /// Feeds inbound wire octets from the peer and returns any connection-visible events.
    public mutating func receive(
        _ bytes: [UInt8]
    ) async throws(TLSHandshakeError) -> [TLSClientEvent] {
        guard state != .closed, state != .idle else {
            throw .connectionClosed
        }
        var events: [TLSClientEvent] = []
        var cursor = bytes.startIndex
        do {
            while let recordEvents = try deframer.pump(bytes, cursor: &cursor, through: &record) {
                for event in recordEvents {
                    try await handle(event, into: &events)
                }
            }
            return events
        }
        catch {
            throw fail(error)
        }
    }

    /// Encrypts and queues outbound application data (only valid once `.connected`).
    public mutating func send(applicationData bytes: [UInt8]) throws(TLSHandshakeError) {
        guard state == .connected else {
            throw .connectionClosed
        }
        do {
            try maintainKeyUpdates()
            try emitApplicationData(bytes)
        }
        catch {
            throw fail(error)
        }
    }

    private mutating func emitApplicationData(_ bytes: [UInt8]) throws(TLSHandshakeError) {
        do {
            try record.send(applicationData: bytes)
        }
        catch {
            throw .record(error)
        }
    }

    /// Queues a `close_notify` alert (§6.1) and transitions to `.closed`.
    public mutating func close() {
        guard !sentCloseNotify, state != .closed else {
            state = .closed
            return
        }
        sentCloseNotify = true
        state = .closed
        try? record.send(alert: TLSAlert(level: TLSAlert.warningLevel, description: .closeNotify))
    }

    mutating func fail(_ error: TLSHandshakeError) -> TLSHandshakeError {
        if state != .closed, let alert = error.alertDescription {
            try? record.send(alert: TLSAlert(level: 2, description: alert))
        }
        state = .closed
        return error
    }

    mutating func emit(handshake bytes: [UInt8]) throws(TLSHandshakeError) {
        do {
            try record.send(handshake: bytes)
        }
        catch {
            throw .record(error)
        }
    }

    static func sniHostname(_ candidate: String?) -> String? {
        guard let candidate, !candidate.isEmpty else {
            return nil
        }
        // RFC 6066 §3: literal IPv4/IPv6 addresses are forbidden in SNI.
        return TLSHostName.isIPAddressLiteral(candidate) ? nil : candidate
    }
}
