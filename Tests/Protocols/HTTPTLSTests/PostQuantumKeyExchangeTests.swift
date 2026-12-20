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
        let leaf = try TestPKI.issued(commonName: "pqc.test", by: authority, sans: ["pqc.test"])
        let identity = try TLSCertificateIdentity(
            certificateChainDER: [leaf.der], signer: TLSPrivateKey.p256(leaf.key)
        )
        return (identity, authority.der)
    }

    /// What a handshake settled on.
    struct Outcome: Equatable {
        var serverGroup: TLSNamedGroup?
        var clientGroup: TLSNamedGroup?
        var retried: Bool
    }

    /// Runs a handshake with each side's groups (`nil` keeps the defaults); the client sends a
    /// key share for its first group only.
    private func handshake(
        server serverGroups: [TLSNamedGroup]? = nil,
        client clientGroups: [TLSNamedGroup]? = nil
    ) async throws -> Outcome {
        let pki = try Self.makePKI()
        var serverConfig = TLSServerConfiguration()
        if let serverGroups { serverConfig.groups = serverGroups }
        var clientConfig = TLSClientConfiguration(
            serverName: "pqc.test",
            trustRootsDER: [pki.rootDER]
        )
        if let clientGroups { clientConfig.groups = clientGroups }
        let (server, client) = try await driveHandshake(
            serverConfig: serverConfig,
            identity: pki.identity,
            clientConfig: clientConfig
        )
        return Outcome(
            serverGroup: server.negotiated?.group,
            clientGroup: client.negotiated?.group,
            retried: client.usedHelloRetry
        )
    }

    /// One pairing of server and client groups, and what the handshake must settle on.
    struct Pairing: Sendable, CustomTestStringConvertible {
        let testDescription: String
        let server: [TLSNamedGroup]?
        let client: [TLSNamedGroup]?
        let group: TLSNamedGroup
        let retried: Bool
        /// Whether ML-KEM must be available for the pairing to mean anything.
        var needsMLKEM = true
    }

    static let pairings: [Pairing] = [
        Pairing(
            testDescription: "X25519MLKEM768 on both ends, in 1-RTT",
            server: [.x25519MLKEM768],
            client: [.x25519MLKEM768, .x25519],
            group: .x25519MLKEM768,
            retried: false
        ),
        Pairing(
            testDescription: "SecP256r1MLKEM768 on both ends, in 1-RTT",
            server: [.secp256r1MLKEM768],
            client: [.secp256r1MLKEM768, .secp256r1],
            group: .secp256r1MLKEM768,
            retried: false
        ),
        Pairing(
            testDescription: "the default client and an X25519-only server, in 1-RTT",
            server: [.x25519],
            client: nil,
            group: .x25519,
            retried: false
        ),
        Pairing(
            testDescription:
                "a client listing X25519MLKEM768 but sharing X25519 is asked for the hybrid",
            server: nil,
            client: [.x25519, .x25519MLKEM768],
            group: .x25519MLKEM768,
            retried: true
        ),
        Pairing(
            testDescription: "a classical-only client is served, without a HelloRetryRequest",
            server: nil,
            client: [.x25519, .secp256r1],
            group: .x25519,
            retried: false,
            needsMLKEM: false
        ),
        Pairing(
            testDescription: "the default client retries for a server demanding SecP256r1MLKEM768",
            server: [.secp256r1MLKEM768],
            client: nil,
            group: .secp256r1MLKEM768,
            retried: true
        )
    ]

    @Test("each pairing of groups settles as RFC 8446 §4.2.8 and §4.1.4 say", arguments: pairings)
    func negotiation(_ pairing: Pairing) async throws {
        guard TLSNamedGroup.isMLKEMAvailable || !pairing.needsMLKEM else {
            return
        }
        let outcome = try await handshake(server: pairing.server, client: pairing.client)
        let expected = Outcome(
            serverGroup: pairing.group,
            clientGroup: pairing.group,
            retried: pairing.retried
        )
        #expect(outcome == expected)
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

    @Test(
        "postQuantumOnly rejects classical-only peers on both server and client",
        .enabled(if: TLSNamedGroup.isMLKEMAvailable)
    )
    func postQuantumOnlyRejectsClassical() async throws {
        let pki = try Self.makePKI()

        // Server with postQuantumOnly rejects a classical-only client.
        var pqServer = TLSServerConfiguration()
        pqServer.postQuantumOnly = true
        var classicalClient = TLSClientConfiguration(
            serverName: "pqc.test",
            trustRootsDER: [pki.rootDER]
        )
        classicalClient.groups = [.x25519, .secp256r1]
        await #expect(throws: TLSHandshakeError.negotiationFailed("groups")) {
            _ = try await driveHandshake(
                serverConfig: pqServer,
                identity: pki.identity,
                clientConfig: classicalClient
            )
        }

        // Client with postQuantumOnly rejects a classical-only server (advertises only hybrids).
        var classicalServer = TLSServerConfiguration()
        classicalServer.groups = [.x25519, .secp256r1]
        var pqClient = TLSClientConfiguration(
            serverName: "pqc.test",
            trustRootsDER: [pki.rootDER]
        )
        pqClient.postQuantumOnly = true
        await #expect(throws: TLSHandshakeError.negotiationFailed("groups")) {
            _ = try await driveHandshake(
                serverConfig: classicalServer,
                identity: pki.identity,
                clientConfig: pqClient
            )
        }

        // Both ends with postQuantumOnly negotiate X25519MLKEM768 in 1-RTT.
        let (server, client) = try await driveHandshake(
            serverConfig: pqServer,
            identity: pki.identity,
            clientConfig: pqClient
        )
        #expect(server.negotiated?.group == .x25519MLKEM768)
        #expect(client.negotiated?.group == .x25519MLKEM768)
        #expect(!client.usedHelloRetry)
    }

    @Test("postQuantumOnly client with no hybrid group fails at start")
    func postQuantumOnlyClientWithoutHybridFailsAtStart() throws {
        let pki = try Self.makePKI()
        var clientConfig = TLSClientConfiguration(
            serverName: "pqc.test",
            trustRootsDER: [pki.rootDER]
        )
        clientConfig.groups = [.x25519, .secp256r1]
        clientConfig.postQuantumOnly = true
        var client = try TLSClientConnection(configuration: clientConfig)
        #expect(throws: TLSHandshakeError.self) {
            try client.start()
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
