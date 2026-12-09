//
//  TLS13SecurityAuditTests.swift
//  HTTPTLSTests
//
//  Regression tests for NVD TLS 1.3 CVEs (t51):
//  - CVE-2026-16317 (CWE-354): outer content_type on encrypted TLS 1.3 records must be
//    application_data (0x17) and covered by AEAD AAD (RFC 8446 §5.2).
//  - CVE-2026-16318 (CWE-401): QUIC transport parameters extension across a HelloRetryRequest
//    completes cleanly without failing or losing peer parameters (RFC 9001 §8.2).
//  - CVE-2026-44452 (CWE-125): zero-length SNI extension, empty server_name_list, and
//    zero-length host_name are rejected with decode_error (RFC 6066 §3).
//  - CVE-2026-53622 (CWE-288/CWE-289): SNI identity selection is ASCII case-insensitive
//    (RFC 4343), so uppercase/mixed-case variants cannot fall back to the default identity.
//

import Crypto
import Testing

@testable internal import HTTPTLS

@Suite("TLS 1.3 CVE/CWE audit regressions (NVD)")
struct TLS13SecurityAuditTests {
    /// Builds a minimal ClientHello handshake body with `extensionPayload` as the `server_name`
    /// extension's data, for parser rejection tests.
    private static func clientHelloMessage(
        serverNameExtension payload: [UInt8]
    )
        -> TLSHandshakeCoalescer.Message
    {
        var body: [UInt8] = [
            0x03, 0x03  // legacy_version = TLS 1.2
        ]
        body += [UInt8](repeating: 0xAA, count: 32)  // random
        body.append(0)  // legacy_session_id (0 bytes)
        body += [0x00, 0x02, 0x13, 0x01]  // cipher_suites: TLS_AES_128_GCM_SHA256
        body += [0x01, 0x00]  // legacy_compression_methods: null

        var extensions: [UInt8] = []
        // supported_versions (0x002B): TLS 1.3 (0x0304)
        extensions += [0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04]
        // server_name (0x0000): raw payload under test
        extensions += [0x00, 0x00]
        extensions += [UInt8(payload.count >> 8), UInt8(payload.count & 0xFF)]
        extensions += payload

        body += [UInt8(extensions.count >> 8), UInt8(extensions.count & 0xFF)]
        body += extensions

        var raw: [UInt8] = [TLSHandshakeType.clientHello.rawValue]
        raw += [
            UInt8((body.count >> 16) & 0xFF),
            UInt8((body.count >> 8) & 0xFF),
            UInt8(body.count & 0xFF)
        ]
        raw += body
        return TLSHandshakeCoalescer.Message(type: .clientHello, raw: raw)
    }

    @Test(
        "CVE-2026-16317: encrypted records reject non-0x17 outer content_type and bind byte 0 in AAD"
    )
    func encryptedRecordRejectsTamperedOuterContentType() throws {
        let hsSecret = SymmetricKey(data: [UInt8](repeating: 0x24, count: 32))
        let secret = SymmetricKey(data: [UInt8](repeating: 0x42, count: 32))
        var sender = TLSRecordLayer()
        try sender.installWriteKeys(suite: .aes128GcmSha256, trafficSecret: hsSecret)
        try sender.installWriteKeys(suite: .aes128GcmSha256, trafficSecret: secret)
        try sender.send(applicationData: Array("secret".utf8))
        let wire = sender.outboundBytes()
        #expect(wire.first == TLSContentType.applicationData.rawValue)

        // Flipping byte 0 on the wire must never silently drop or accept the record.
        for forged: UInt8 in [0x14, 0x15, 0x16, 0x18, 0x00] {
            var receiver = TLSRecordLayer()
            try receiver.installReadKeys(suite: .aes128GcmSha256, trafficSecret: hsSecret)
            try receiver.installReadKeys(suite: .aes128GcmSha256, trafficSecret: secret)
            var mutated = wire
            mutated[0] = forged
            #expect(throws: TLSRecordError.self) {
                _ = try receiver.receive(mutated)
            }
        }

        // Direct protector check: byte 0 of the wire header is part of the AEAD AAD, not hardcoded.
        var protector = TLSRecordProtector(suite: .aes128GcmSha256, trafficSecret: secret)
        var alteredHeader = Array(wire.prefix(TLSRecordLimits.headerLength))
        alteredHeader[0] = TLSContentType.handshake.rawValue
        #expect(throws: TLSRecordError.badRecordMac) {
            _ = try protector.open(
                header: alteredHeader[...],
                body: wire[TLSRecordLimits.headerLength...]
            )
        }
    }

    @Test(
        "CVE-2026-44452: empty SNI extension, empty server_name_list, and empty host_name fail with decode_error"
    )
    func malformedSNIRejected() {
        let malformedPayloads: [[UInt8]] = [
            [],  // zero-length SNI extension
            [0x00, 0x00],  // empty server_name_list (RFC 6066 §3 requires <1..2^16-1>)
            [0x00, 0x03, 0x00, 0x00, 0x00]  // host_name entry with 0-length name
        ]
        for payload in malformedPayloads {
            let message = Self.clientHelloMessage(serverNameExtension: payload)
            #expect(throws: TLSHandshakeError.self) {
                _ = try TLSClientHello.parse(message)
            }
        }
    }

    @Test(
        "CVE-2026-53622: SNI lookup matches ASCII case variants instead of falling back to default")
    func sniSelectionIsASCIICaseInsensitive() throws {
        let authority = try TestPKI.certificateAuthority()
        let fallback = try TestPKI.issued(commonName: "default.test", by: authority)
        let tenant = try TestPKI.issued(commonName: "api.example.test", by: authority)
        let defaultIdentity = try TLSCertificateIdentity(
            certificateChainDER: [fallback.der],
            signer: TLSPrivateKey.p256(fallback.key)
        )
        let tenantIdentity = try TLSCertificateIdentity(
            certificateChainDER: [tenant.der],
            signer: TLSPrivateKey.p256(tenant.key)
        )
        let catalog = TLSIdentityCatalog(
            defaultIdentity: defaultIdentity,
            sniIdentities: ["Api.Example.Test": tenantIdentity]
        )

        for variant in ["api.example.test", "API.EXAMPLE.TEST", "aPi.ExAmPlE.tEsT"] {
            #expect(catalog.identity(forServerName: variant).certificateChainDER == [tenant.der])
        }
        #expect(catalog.identity(forServerName: "other.test").certificateChainDER == [fallback.der])
        #expect(catalog.identity(forServerName: nil).certificateChainDER == [fallback.der])
    }

    @Test("CVE-2026-16318: QUIC transport parameters survive a HelloRetryRequest round-trip")
    func quicTransportParametersSurviveHelloRetryRequest() async throws {
        let authority = try TestPKI.certificateAuthority()
        let leaf = try TestPKI.issued(
            commonName: "quic-hrr.test",
            by: authority,
            sans: ["quic-hrr.test"]
        )
        let serverParams: [UInt8] = [0x0F, 0x02, 0xAA, 0xBB]
        let clientParams: [UInt8] = [0x0F, 0x02, 0x11, 0x22]

        var serverConfig = TLSServerConfiguration()
        serverConfig.alpnProtocols = ["h3"]
        serverConfig.groups = [.secp256r1]  // force HRR against a client sharing X25519 first
        serverConfig.quicTransportParameters = serverParams
        var server = TLSServerConnection(
            configuration: serverConfig,
            identity: try TLSCertificateIdentity(
                certificateChainDER: [leaf.der],
                signer: TLSPrivateKey.p256(leaf.key)
            )
        )

        var clientConfig = TLSClientConfiguration(
            serverName: "quic-hrr.test",
            trustRootsDER: [authority.der]
        )
        clientConfig.alpnProtocols = ["h3"]
        clientConfig.groups = [.x25519, .secp256r1]
        clientConfig.quicTransportParameters = clientParams
        var client = try TLSClientConnection(configuration: clientConfig)
        try client.start()

        // Drive the QUIC handshake flight by flight (CH1 -> HRR -> CH2 -> server flight -> Finished).
        var serverDone = false
        var clientDone = false
        for _ in 0 ..< 8 where !(serverDone && clientDone) {
            for flight in client.drainQUICHandshakeFlights() {
                let events = try await server.receiveQUICCrypto(flight.bytes)
                if events.contains(where: {
                    if case .handshakeCompleted = $0 {
                        true
                    }
                    else {
                        false
                    }
                }) {
                    serverDone = true
                }
            }
            for flight in server.drainQUICHandshakeFlights() {
                let events = try await client.receiveQUICCrypto(flight.bytes)
                if events.contains(where: {
                    if case .handshakeCompleted = $0 {
                        true
                    }
                    else {
                        false
                    }
                }) {
                    clientDone = true
                }
            }
        }
        #expect(serverDone)
        #expect(clientDone)
        #expect(client.usedHelloRetry)
        #expect(server.peerQUICTransportParameters == clientParams)
        #expect(client.peerQUICTransportParameters == serverParams)
    }
}
