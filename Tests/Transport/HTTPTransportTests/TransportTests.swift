//
//  TransportTests.swift
//  HTTPTransportTests
//
//  RED→GREEN driver for the transport abstraction: backbone selection and the in-memory fake.
//

import Testing

@testable import HTTPTransport

@Suite("Transport abstraction & backbone selection")
struct TransportTests {
    @Test("the factory wires each real backbone flag to its implementation")
    func factorySelectsBackbone() throws {
        // `.fake` binds no port; `.portableTLS` needs a TLS identity + the opt-in HTTP_PORTABLE_TLS
        // build, so it is covered by the gated portable-TLS suite, not this cleartext battery. The rest
        // are platform-specific and the factory throws for an off-platform backbone, so each side tests
        // only its own: the Network.framework / kqueue / Dispatch / swift-system stack on Darwin, the
        // epoll stack on Linux (Glibc).
        #if canImport(Darwin)
            // `.unixDomainSocket` needs a socket path (covered by its own suite); `.fake` binds no
            // port; `.portableTLS` needs the opt-in build; `.posixEpoll` is the Linux side.
            let platformBackbones = TransportBackbone.allCases.filter {
                $0 != .fake && $0 != .portableTLS && $0 != .posixEpoll
                    && $0 != .ioUring && $0 != .unixDomainSocket
            }
        #else
            let platformBackbones: [TransportBackbone] = [.posixEpoll]
        #endif
        for backbone in platformBackbones {
            let configuration = TransportConfiguration(port: 0, backbone: backbone)
            let made = try TransportFactory.make(configuration)
            #expect(made.backbone == backbone)
        }
    }

    @Test("FakeTransport yields its seeded connections in order")
    func fakeTransportYieldsConnections() async {
        let transport = FakeTransport(connections: [
            FakeConnection(id: TransportConnectionID(1)),
            FakeConnection(id: TransportConnectionID(2))
        ])
        var ids: [TransportConnectionID] = []
        for await connection in await transport.start() {
            ids.append(connection.id)
        }
        #expect(ids == [TransportConnectionID(1), TransportConnectionID(2)])
    }

    @Test("TransportTLS pins TLS 1.3-only by default, and stores a custom range (audit T-F5)")
    func tlsVersionDefaults() {
        let strict = TransportTLS(pkcs12: [], passphrase: "")
        #expect(strict.minVersion == .tlsV13)
        #expect(strict.maxVersion == .tlsV13)  // ceiling pinned, not left open to future drafts

        let compat = TransportTLS(
            pkcs12: [],
            passphrase: "",
            minVersion: .tlsV12,
            maxVersion: .tlsV13
        )
        #expect(compat.minVersion == .tlsV12)
        #expect(compat.maxVersion == .tlsV13)
    }

    @Test("FakeConnection delivers inbound bytes then EOF, and records sent bytes")
    func fakeConnectionRoundTrip() async throws {
        let connection = FakeConnection(id: TransportConnectionID(1), inbound: Array("ping".utf8))
        let chunk = await connection.receive(maxLength: 16)
        #expect(chunk.map { String(decoding: $0, as: Unicode.UTF8.self) } == "ping")

        let eof = await connection.receive(maxLength: 16)
        #expect(eof == nil)

        try await connection.send(Array("pong".utf8))
        let sent = await connection.sentBytes()
        #expect(String(decoding: sent, as: Unicode.UTF8.self) == "pong")
    }
}
