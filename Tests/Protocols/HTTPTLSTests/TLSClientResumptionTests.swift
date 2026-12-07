//
//  TLSClientResumptionTests.swift
//  HTTPTLSTests
//
//  RFC 8446 §2.2 PSK resumption for the client, paired back-to-back with `TLSServerConnection`
//  and its ticket vault: tickets kept from NewSessionTicket, offered once, bound over the
//  truncated ClientHello (and the HelloRetryRequest transcript), accepted with the certificate
//  flight skipped, or refused for a full handshake.
//

import Crypto
import HTTPTransport
import Synchronization
import Testing

@testable internal import HTTPTLS

@Suite("RFC 8446 §2.2 — TLS 1.3 client session resumption")
struct TLSClientResumptionTests {
    private struct Peers {
        let ca: TestPKI.Entity
        let identity: TLSCertificateIdentity
        let vault: TLSStatelessTicketVault
    }

    private static func peers() throws -> Peers {
        let ca = try TestPKI.certificateAuthority()
        let leaf = try TestPKI.issued(commonName: "resume.test", by: ca, sans: ["resume.test"])
        let key = try #require(Self.ticketKey(named: 7))
        return Peers(
            ca: ca,
            identity: try TLSCertificateIdentity(
                certificateChainDER: [leaf.der],
                signer: TLSPrivateKey.p256(leaf.key)
            ),
            vault: try #require(TLSStatelessTicketVault(keys: [key]))
        )
    }

    private static func server(
        _ peers: Peers,
        vault: TLSStatelessTicketVault? = nil,
        groups: [TLSNamedGroup]? = nil
    ) -> TLSServerConnection {
        var configuration = TLSServerConfiguration()
        configuration.alpnProtocols = ["h2", "http/1.1"]
        configuration.ticketVault = vault ?? peers.vault
        if let groups {
            configuration.groups = groups
            configuration.cookieProvider = { Array($0.prefix(16)) }
        }
        return TLSServerConnection(configuration: configuration, identity: peers.identity)
    }

    private static func client(
        _ peers: Peers,
        cache: TLSClientSessionCache,
        alpn: [String] = ["h2", "http/1.1"]
    ) throws -> TLSClientConnection {
        var configuration = TLSClientConfiguration(
            serverName: "resume.test",
            trustRootsDER: [peers.ca.der]
        )
        configuration.alpnProtocols = alpn
        configuration.sessionCache = cache
        return try TLSClientConnection(configuration: configuration)
    }

    /// Runs one handshake, lets the server issue `tickets` tickets, and returns both sides' view.
    private static func connect(
        client: inout TLSClientConnection,
        server: inout TLSServerConnection,
        tickets: Int = 2
    ) async throws -> (client: TLSNegotiatedParameters?, server: TLSNegotiatedParameters?) {
        try client.start()
        var clientParameters: TLSNegotiatedParameters?
        var serverParameters: TLSNegotiatedParameters?
        for round in 0 ..< 12 {
            let toServer = client.outboundBytes()
            for event in toServer.isEmpty ? [] : try await server.receive(toServer) {
                if case .handshakeCompleted(let parameters) = event {
                    serverParameters = parameters
                    for _ in 0 ..< tickets {
                        try server.issueSessionTicket()
                    }
                }
            }
            let toClient = server.outboundBytes()
            for event in toClient.isEmpty ? [] : try await client.receive(toClient) {
                if case .handshakeCompleted(let parameters) = event {
                    clientParameters = parameters
                }
            }
            if toServer.isEmpty, toClient.isEmpty, round > 0 {
                break
            }
        }
        return (clientParameters, serverParameters)
    }

    @Test("a ticket from a full handshake resumes the next one, which skips the certificate")
    func resumesFromATicket() async throws {
        let peers = try Self.peers()
        let cache = TLSClientSessionCache()
        var first = try Self.client(peers, cache: cache)
        var firstServer = Self.server(peers)
        let full = try await Self.connect(client: &first, server: &firstServer)
        #expect(full.client?.resumed == false && full.server?.resumed == false)
        #expect(full.client?.alpnProtocol == "h2")

        var second = try Self.client(peers, cache: cache)
        var secondServer = Self.server(peers)
        let resumed = try await Self.connect(client: &second, server: &secondServer)
        #expect(resumed.client?.resumed == true && resumed.server?.resumed == true)
        #expect(second.serverCertificateChain.isEmpty, "a resumed server sends no certificate")
        #expect(cache.resumedHandshakes == 1)

        // Application data flows under the resumed keys.
        try second.send(applicationData: Array("ping".utf8))
        let delivered = try await secondServer.receive(second.outboundBytes())
        #expect(delivered.contains(.applicationData(Array("ping".utf8))))
    }

    @Test("a ticket is offered once: two tickets resume two handshakes, the third is full")
    func ticketsAreSingleUse() async throws {
        let peers = try Self.peers()
        let cache = TLSClientSessionCache()
        var seed = try Self.client(peers, cache: cache)
        var seedServer = Self.server(peers)
        _ = try await Self.connect(client: &seed, server: &seedServer)
        var outcomes: [Bool?] = []
        for _ in 0 ..< 3 {
            var client = try Self.client(peers, cache: cache)
            var server = Self.server(peers)
            let outcome = try await Self.connect(client: &client, server: &server, tickets: 0)
            outcomes.append(outcome.client?.resumed)
        }
        #expect(outcomes == [true, true, false])
    }

    @Test("resumption survives a HelloRetryRequest, the binder covering its transcript")
    func resumesAcrossHelloRetryRequest() async throws {
        let peers = try Self.peers()
        let cache = TLSClientSessionCache()
        var seed = try Self.client(peers, cache: cache)
        var seedServer = Self.server(peers)
        _ = try await Self.connect(client: &seed, server: &seedServer)

        var client = try Self.client(peers, cache: cache)
        var server = Self.server(peers, groups: [.secp256r1])  // the client shares X25519 first
        let outcome = try await Self.connect(client: &client, server: &server)
        #expect(outcome.client?.usedHelloRetry == true)
        #expect(outcome.client?.resumed == true && outcome.server?.resumed == true)
    }

    @Test("a server that cannot open the ticket completes a full handshake instead")
    func refusedTicketFallsBackToFullHandshake() async throws {
        let peers = try Self.peers()
        let cache = TLSClientSessionCache()
        var seed = try Self.client(peers, cache: cache)
        var seedServer = Self.server(peers)
        _ = try await Self.connect(client: &seed, server: &seedServer)

        let otherKey = try #require(Self.ticketKey(named: 9))
        let rotated = try #require(TLSStatelessTicketVault(keys: [otherKey]))
        var client = try Self.client(peers, cache: cache)
        var server = Self.server(peers, vault: rotated)
        let outcome = try await Self.connect(client: &client, server: &server)
        #expect(outcome.client?.resumed == false && outcome.server?.resumed == false)
        #expect(!client.serverCertificateChain.isEmpty, "a full handshake validates a certificate")
    }

    @Test("a ticket negotiated for a protocol the client no longer offers is not offered")
    func alpnMismatchIsNotOffered() async throws {
        let peers = try Self.peers()
        let cache = TLSClientSessionCache()
        var seed = try Self.client(peers, cache: cache)
        var seedServer = Self.server(peers)
        _ = try await Self.connect(client: &seed, server: &seedServer)  // h2 negotiated

        var client = try Self.client(peers, cache: cache, alpn: ["http/1.1"])
        var server = Self.server(peers)
        let outcome = try await Self.connect(client: &client, server: &server, tickets: 0)
        #expect(outcome.client?.resumed == false)
    }

    @Test("an expired ticket is dropped, not offered")
    func expiredTicketIsDropped() {
        let clock = Mutex<UInt64>(0)
        let cache = TLSClientSessionCache(maxServers: 4, maxTicketsPerServer: 4) {
            clock.withLock(\.self)
        }
        cache.store(Self.ticket(lifetimeSeconds: 1), for: "resume.test")
        clock.withLock { $0 = 999 }
        #expect(cache.take(for: "resume.test") { _ in true } != nil, "alive at 999 ms")
        cache.store(Self.ticket(lifetimeSeconds: 1), for: "resume.test")
        clock.withLock { $0 = 2_000 }
        #expect(cache.take(for: "resume.test") { _ in true } == nil, "expired at 1 s")
    }

    @Test("the cache keeps at most its per-server and server limits, oldest first")
    func cacheIsBounded() {
        let cache = TLSClientSessionCache(maxServers: 2, maxTicketsPerServer: 2) { 0 }
        for age in UInt32(1) ... 3 {
            cache.store(Self.ticket(ageAdd: age), for: "a")
        }
        cache.store(Self.ticket(), for: "b")
        cache.store(Self.ticket(), for: "c")  // evicts "a", the oldest server
        #expect(cache.take(for: "a") { _ in true } == nil)
        #expect(cache.take(for: "b") { _ in true } != nil)
        #expect(cache.take(for: "c") { _ in true } != nil)
    }

    @Test("a ServerHello selecting a PSK that was not offered is an illegal_parameter")
    func unofferedSelectionIsRejected() throws {
        let peers = try Self.peers()
        var client = try Self.client(peers, cache: TLSClientSessionCache())
        var hello = TLSClientCodec.ParsedServerHello(
            random: [UInt8](repeating: 1, count: 32),
            sessionID: [],
            cipherSuite: .aes128GcmSha256
        )
        hello.selectedIdentity = 0
        #expect(throws: TLSHandshakeError.self) {
            _ = try client.acceptedPreSharedKey(hello)
        }
        client.offeredTicket = Self.ticket()
        hello.selectedIdentity = 1
        #expect(throws: TLSHandshakeError.self) {
            _ = try client.acceptedPreSharedKey(hello)
        }
        hello.selectedIdentity = 0
        #expect(try client.acceptedPreSharedKey(hello) != nil)
    }

    private static func ticketKey(named byte: UInt8) -> TLSTicketKey? {
        TLSTicketKey(name: [UInt8](repeating: byte, count: 8), secret: SymmetricKey(size: .bits256))
    }

    private static func ticket(
        lifetimeSeconds: UInt32 = 3_600,
        ageAdd: UInt32 = 0
    ) -> TLSClientSessionTicket {
        TLSClientSessionTicket(
            identity: [1, 2, 3],
            preSharedKey: SymmetricKey(size: .bits256),
            hash: .sha256,
            receivedAtMilliseconds: 0,
            lifetimeSeconds: lifetimeSeconds,
            ageAdd: ageAdd,
            alpnProtocol: nil
        )
    }
}
