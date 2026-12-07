//
//  QUICTransportParametersExtensionTests.swift
//  HTTPTLSTests
//
//  RFC 9001 §8.2 (`docs/standards/rfc9001.txt`): a QUIC endpoint requires the
//  quic_transport_parameters extension (missing_extension otherwise), and a TLS endpoint not using
//  QUIC refuses it (unsupported_extension).
//

import Crypto
import HTTPTLSRSA
import HTTPTransport
import Testing

@testable internal import HTTPTLS

@Suite("RFC 9001 §8.2 — the quic_transport_parameters extension")
struct QUICTransportParametersExtensionTests {
    private static func handshake(
        clientSendsParameters: Bool,
        serverUsesQUIC: Bool
    ) async throws {
        let ca = try TestPKI.certificateAuthority()
        let leaf = try TestPKI.issued(commonName: "example.com", by: ca, sans: ["example.com"])
        var serverConfig = TLSServerConfiguration()
        serverConfig.alpnProtocols = ["h3"]
        if serverUsesQUIC { serverConfig.quicTransportParameters = [0x0F, 0x00] }
        var server = TLSServerConnection(
            configuration: serverConfig,
            identity: try TLSCertificateIdentity(
                certificateChainDER: [leaf.der],
                signer: TLSPrivateKey.p256(leaf.key)
            )
        )
        var clientConfig = TLSClientConfiguration(
            serverName: "example.com",
            trustRootsDER: [ca.der]
        )
        clientConfig.alpnProtocols = ["h3"]
        if clientSendsParameters { clientConfig.quicTransportParameters = [0x0F, 0x00] }
        var client = try TLSClientConnection(configuration: clientConfig)
        try client.start()
        // A QUIC client hands its ClientHello to QUIC as CRYPTO data; frame it as a TLS record so
        // every server under test reads it the way TLS over TCP delivers it.
        let clientHello =
            clientSendsParameters
            ? Self.record(client.drainQUICHandshakeFlights().flatMap(\.bytes))
            : client.outboundBytes()
        _ = try await server.receive(clientHello)
    }

    /// One TLS handshake record (RFC 8446 §5.1) carrying `fragment`.
    private static func record(_ fragment: [UInt8]) -> [UInt8] {
        [0x16, 0x03, 0x01, UInt8(fragment.count >> 8), UInt8(fragment.count & 0xFF)] + fragment
    }

    @Test("A QUIC server closes with missing_extension when the ClientHello lacks the extension")
    func quicServerRequiresTheExtension() async {
        await #expect(throws: TLSHandshakeError.missingExtension(.quicTransportParameters)) {
            try await Self.handshake(clientSendsParameters: false, serverUsesQUIC: true)
        }
    }

    @Test("A TLS server not using QUIC closes with unsupported_extension when offered it")
    func tcpServerRefusesTheExtension() async {
        await #expect(throws: TLSHandshakeError.unsupportedExtension(.quicTransportParameters)) {
            try await Self.handshake(clientSendsParameters: true, serverUsesQUIC: false)
        }
        #expect(
            TLSHandshakeError.unsupportedExtension(.quicTransportParameters).alertDescription
                == .unsupportedExtension
        )
    }

    @Test("Matching configurations proceed")
    func matchingConfigurationsProceed() async throws {
        try await Self.handshake(clientSendsParameters: true, serverUsesQUIC: true)
        try await Self.handshake(clientSendsParameters: false, serverUsesQUIC: false)
    }
}
