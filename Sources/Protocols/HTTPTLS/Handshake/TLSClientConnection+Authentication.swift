//
//  TLSClientConnection+Authentication.swift
//  HTTPTLS
//
//  RFC 8446 §4.3 / §4.4 — EncryptedExtensions, CertificateRequest, the server's Certificate
//  (RFC 5280 path + RFC 6125 host validation), CertificateVerify, and Finished, then the client's
//  Finished flight and the application traffic keys, for ``TLSClientConnection``.
//

internal import AemiKernels
internal import Crypto

extension TLSClientConnection {
    mutating func processEncryptedExtensions(
        _ message: TLSHandshakeCoalescer.Message
    ) throws(TLSHandshakeError) {
        let extensions = try TLSClientCodec.parseEncryptedExtensions(message)
        if let alpn = extensions.alpnProtocol {
            guard configuration.alpnProtocols.contains(alpn) else {
                throw .illegalParameter("unoffered ALPN protocol selected")  // RFC 7301 §3.2
            }
            selectedAlpn = alpn
        }
        peerQUICTransportParameters = try TLSQUICTransportParametersRule.accept(
            local: configuration.quicTransportParameters,
            peer: extensions.quicTransportParameters
        )
        if let limit = extensions.recordSizeLimit {
            peerRecordSizeLimit = limit
            record.maxOutboundFragmentLength = max(1, limit - 1)  // RFC 8449 §4: minus content type
        }
        transcript?.append(message.raw)
        // §2.2: a resumed handshake authenticates the server by the PSK, not a certificate.
        let nextState: TLSClientHandshakeState =
            resumed ? .expectingServerFinished : .expectingServerCertificateOrRequest
        try advanceState(to: nextState)
    }

    /// §4.3.2: a CertificateRequest — this client has no certificate, so it will answer with an
    /// empty Certificate (§4.4.2) and no CertificateVerify.
    mutating func processCertificateRequest(
        _ message: TLSHandshakeCoalescer.Message
    ) throws(TLSHandshakeError) {
        var reader = TLSHandshakeReader(message.body)
        let context = try reader.vector8("CertificateRequest.certificate_request_context")
        guard context.isEmpty else {
            throw .illegalParameter("non-empty handshake CertificateRequest context")
        }
        _ = try reader.vector16("CertificateRequest.extensions")
        try reader.expectEnd(of: "CertificateRequest")
        serverRequestedClientCertificate = true
        transcript?.append(message.raw)
        try advanceState(to: .expectingServerCertificate)
    }

    mutating func processServerCertificate(
        _ message: TLSHandshakeCoalescer.Message
    ) async throws(TLSHandshakeError) {
        serverCertificateChain = try TLSCertificateCodec.parseServerCertificate(message)
        try await chainValidator.requireAccepted(serverCertificateChain)  // RFC 5280 §6 + RFC 6125
        transcript?.append(message.raw)
        try advanceState(to: .expectingServerCertificateVerify)
    }

    mutating func processServerCertificateVerify(
        _ message: TLSHandshakeCoalescer.Message
    ) throws(TLSHandshakeError) {
        try TLSCertificateVerify.verifyPeer(
            message,
            expecting: serverSignatureExpectation,
            chain: serverCertificateChain,
            transcript: &transcript
        )
        try advanceState(to: .expectingServerFinished)
    }

    /// §4.4.3: the server signs under a scheme we offered, with the server context.
    private var serverSignatureExpectation: TLSCertificateVerify.PeerExpectation {
        .init(
            offered: configuration.signatureSchemes,
            verifier: configuration.certificateVerifier,
            context: TLSCertificateVerify.serverContext
        )
    }

    mutating func processServerFinished(
        _ message: TLSHandshakeCoalescer.Message,
        into events: inout [TLSClientEvent]
    ) throws(TLSHandshakeError) {
        guard let suite = selectedSuite, var ladder = schedule,
            let serverSecret = serverHandshakeSecret,
            let clientSecret = clientHandshakeSecret, let beforeFinished = transcript?.currentHash
        else {
            throw .internalError("server Finished without handshake secrets")
        }
        let peerVerifyData = try TLSFinishedCodec.parseVerifyData(message, hash: suite.hash)
        let expected = ladder.finishedVerifyData(
            trafficSecret: serverSecret,
            transcriptHash: beforeFinished
        )
        guard Self.constantTimeEqual(Array(peerVerifyData), expected) else {
            throw .invalidFinished  // §4.4.4 — decrypt_error
        }
        transcript?.append(message.raw)
        let serverFinishedHash = transcript?.currentHash ?? []
        let applicationSecrets: (client: SymmetricKey, server: SymmetricKey)
        do {
            try ladder.deriveMasterSecret()
            applicationSecrets = (
                try ladder.clientApplicationTrafficSecret(transcriptHash: serverFinishedHash),
                try ladder.serverApplicationTrafficSecret(transcriptHash: serverFinishedHash)
            )
        }
        catch {
            throw .internalError("client master secret schedule")
        }
        try sendClientFinished(
            ladder: ladder,
            suite: suite,
            clientSecret: clientSecret,
            application: applicationSecrets
        )
        // §7.1: the resumption master secret covers the transcript through the client Finished.
        resumptionMasterSecret = try? ladder.resumptionMasterSecret(
            transcriptHash: transcript?.currentHash ?? []
        )
        if resumed {
            configuration.sessionCache?.recordResumption()
        }
        offeredTicket = nil
        schedule = ladder
        let parameters = TLSNegotiatedParameters(
            cipherSuite: suite,
            group: selectedGroup,
            alpnProtocol: selectedAlpn,
            serverName: configuration.serverName,
            resumed: resumed,
            usedHelloRetry: usedHelloRetry,
            clientCertificateChainDER: serverRequestedClientCertificate
                ? (configuration.clientIdentity?.certificateChainDER ?? []) : [],
            peerRecordSizeLimit: peerRecordSizeLimit
        )
        negotiated = parameters
        try advanceState(to: .connected)
        events.append(.handshakeCompleted(parameters))
    }

    /// §4.4.4: the client flight (an empty Certificate if one was requested, then Finished) under
    /// the handshake write keys, then the application traffic keys in both directions.
    private mutating func sendClientFinished(
        ladder: TLSKeySchedule,
        suite: TLSCipherSuite,
        clientSecret: SymmetricKey,
        application: (client: SymmetricKey, server: SymmetricKey)
    ) throws(TLSHandshakeError) {
        var flight: [UInt8] = []
        if serverRequestedClientCertificate {
            if let identity = configuration.clientIdentity {
                let cert = TLSCertificateCodec.certificate(chainDER: identity.certificateChainDER)
                transcript?.append(cert)
                flight.append(contentsOf: cert)
                let content = TLSCertificateVerify.signedContent(
                    context: TLSCertificateVerify.clientContext,
                    transcriptHash: transcript?.currentHash ?? []
                )
                let signature: TLSSignature
                do {
                    signature = try identity.signatureSynchronously(
                        over: content, algorithms: configuration.signatureSchemes
                    )
                }
                catch {
                    throw .internalError("client CertificateVerify signing failed: \(error)")
                }
                let verify = TLSCertificateVerify(
                    scheme: signature.scheme, signature: signature.bytes
                )
                .encoded()
                transcript?.append(verify)
                flight.append(contentsOf: verify)
            }
            else {
                let empty = TLSCertificateCodec.certificate(chainDER: [])
                transcript?.append(empty)
                flight.append(contentsOf: empty)
            }
        }
        let verifyData = ladder.finishedVerifyData(
            trafficSecret: clientSecret,
            transcriptHash: transcript?.currentHash ?? []
        )
        let finished = TLSFinishedCodec.finished(verifyData: verifyData)
        transcript?.append(finished)
        flight.append(contentsOf: finished)
        if configuration.quicTransportParameters != nil {
            quicOutboundFlights.append((level: 2, bytes: flight))
            quicApplicationSecrets = (
                suite: suite, client: application.client, server: application.server
            )
        }
        else {
            try emit(handshake: flight)
            do {
                try record.installReadKeys(suite: suite, trafficSecret: application.server)
                try record.installWriteKeys(suite: suite, trafficSecret: application.client)
            }
            catch {
                throw .record(error)
            }
        }
    }

    private static func constantTimeEqual(_ lhs: [UInt8], _ rhs: [UInt8]) -> Bool {
        AemiKernels.constantTimeEqual(lhs, rhs)
    }

    mutating func maintainKeyUpdates() throws(TLSHandshakeError) {
        guard state == .connected else {
            return
        }
        try keyUpdates.maintain(record: &record)
    }
}
