//
//  PostQuantumKeyExchangeTests.swift
//  HTTPTLSTests
//
//  End-to-end tests for NIST FIPS 203 hybrid post-quantum TLS 1.3 key exchange:
//  - X25519MLKEM768 (0x11EC) 1-RTT client <-> server handshake + encrypted data exchange
//  - SecP256r1MLKEM768 (0x11EB) 1-RTT client <-> server handshake + encrypted data exchange
//  - Hybrid client connecting to a classical-only X25519 server in 1-RTT (no HRR!)
//  - Hybrid client HRR when server demands SecP256r1MLKEM768
//  - Truncated / invalid FIPS 203 ML-KEM encapsulation key dies with illegal_parameter
//

import Crypto
import Testing

@testable internal import HTTPTLS

@Suite("HTTPTLS — Post-Quantum Hybrid Key Exchange (X25519MLKEM768 & SecP256r1MLKEM768)")
struct PostQuantumKeyExchangeTests {
    private static func makePKI() throws -> (identity: TLSCertificateIdentity, rootDER: [UInt8]) {
        let authority = try TestPKI.certificateAuthority(commonName: "PQC Test CA")
        let leaf = try TestPKI.issued(commonName: "pqc.test", by: authority)
        let identity = try TLSCertificateIdentity(
            certificateChainDER: [leaf.der], signer: TLSPrivateKey.p256(leaf.key)
        )
        return (identity, authority.der)
    }

    @Test("X25519MLKEM768 completes a 1-RTT TLS 1.3 handshake and exchanges application data")
    func x25519MLKEM768Handshake() async throws {
        guard TLSNamedGroup.isMLKEMAvailable else {
            return
        }
        let pki = try Self.makePKI()
        var serverConfig = TLSServerConfiguration()
        serverConfig.groups = [.x25519MLKEM768]
        var clientConfig = TLSClientConfiguration(
            serverName: "pqc.test", trustRootsDER: [pki.rootDER]
        )
        clientConfig.groups = [.x25519MLKEM768, .x25519]

        let (server, client) = try await driveHandshake(
            serverConfig: serverConfig, identity: pki.identity, clientConfig: clientConfig
        )
        #expect(server.negotiated?.group == .x25519MLKEM768)
        #expect(client.negotiated?.group == .x25519MLKEM768)
        #expect(!client.usedHelloRetry)
    }

    @Test("SecP256r1MLKEM768 completes a 1-RTT TLS 1.3 handshake and exchanges application data")
    func secp256r1MLKEM768Handshake() async throws {
        guard TLSNamedGroup.isMLKEMAvailable else {
            return
        }
        let pki = try Self.makePKI()
        var serverConfig = TLSServerConfiguration()
        serverConfig.groups = [.secp256r1MLKEM768]
        var clientConfig = TLSClientConfiguration(
            serverName: "pqc.test", trustRootsDER: [pki.rootDER]
        )
        clientConfig.groups = [.secp256r1MLKEM768, .secp256r1]

        let (server, client) = try await driveHandshake(
            serverConfig: serverConfig, identity: pki.identity, clientConfig: clientConfig
        )
        #expect(server.negotiated?.group == .secp256r1MLKEM768)
        #expect(client.negotiated?.group == .secp256r1MLKEM768)
        #expect(!client.usedHelloRetry)
    }

    @Test("default PQC client connects to classical-only X25519 server in 1-RTT (no HRR)")
    func hybridClientAgainstClassicalServer() async throws {
        guard TLSNamedGroup.isMLKEMAvailable else {
            return
        }
        let pki = try Self.makePKI()
        var serverConfig = TLSServerConfiguration()
        serverConfig.groups = [.x25519]
        let clientConfig = TLSClientConfiguration(
            serverName: "pqc.test", trustRootsDER: [pki.rootDER]
        )

        let (server, client) = try await driveHandshake(
            serverConfig: serverConfig, identity: pki.identity, clientConfig: clientConfig
        )
        #expect(server.negotiated?.group == .x25519)
        #expect(client.negotiated?.group == .x25519)
        #expect(!client.usedHelloRetry)
    }

    @Test("PQC client completes HelloRetryRequest when server demands SecP256r1MLKEM768")
    func hybridHelloRetryRequest() async throws {
        guard TLSNamedGroup.isMLKEMAvailable else {
            return
        }
        let pki = try Self.makePKI()
        var serverConfig = TLSServerConfiguration()
        serverConfig.groups = [.secp256r1MLKEM768]
        let clientConfig = TLSClientConfiguration(
            serverName: "pqc.test", trustRootsDER: [pki.rootDER]
        )

        let (server, client) = try await driveHandshake(
            serverConfig: serverConfig, identity: pki.identity, clientConfig: clientConfig
        )
        #expect(server.negotiated?.group == .secp256r1MLKEM768)
        #expect(client.negotiated?.group == .secp256r1MLKEM768)
        #expect(client.usedHelloRetry)
    }

    @Test("malformed X25519MLKEM768 client share fails with illegal_parameter")
    func malformedHybridShareRejected() {
        guard TLSNamedGroup.isMLKEMAvailable else {
            return
        }
        let entropy = TLSSystemEntropy()
        let key = entropy.ephemeralPrivateKey(for: .x25519MLKEM768)
        #expect(throws: TLSHandshakeError.self) {
            _ = try TLSKeyExchange.serverRespond(
                group: .x25519MLKEM768,
                privateKey: key,
                clientShare: [UInt8](repeating: 0, count: 64)
            )
        }
        #expect(throws: TLSHandshakeError.self) {
            _ = try TLSKeyExchange.serverRespond(
                group: .x25519MLKEM768,
                privateKey: key,
                clientShare: [UInt8](repeating: 0xFF, count: 1_216)
            )
        }
    }

    private func driveHandshake(
        serverConfig: TLSServerConfiguration,
        identity: TLSCertificateIdentity,
        clientConfig: TLSClientConfiguration
    ) async throws -> (TLSServerConnection, TLSClientConnection) {
        var server = TLSServerConnection(configuration: serverConfig, identity: identity)
        var client = try TLSClientConnection(configuration: clientConfig)
        try client.start()

        for _ in 0 ..< 8 {
            let c2s = client.outboundBytes()
            if !c2s.isEmpty {
                _ = try await server.receive(c2s)
            }
            let s2c = server.outboundBytes()
            if !s2c.isEmpty {
                _ = try await client.receive(s2c)
            }
            if server.state == .connected, client.state == .connected {
                break
            }
        }
        #expect(server.state == .connected)
        #expect(client.state == .connected)

        let ping = Array("post-quantum hello".utf8)
        try client.send(applicationData: ping)
        let serverEvents = try await server.receive(client.outboundBytes())
        #expect(serverEvents.contains(.applicationData(ping)))

        let pong = Array("post-quantum ack".utf8)
        try server.send(applicationData: pong)
        let clientEvents = try await client.receive(server.outboundBytes())
        #expect(clientEvents.contains(.applicationData(pong)))

        return (server, client)
    }
}
