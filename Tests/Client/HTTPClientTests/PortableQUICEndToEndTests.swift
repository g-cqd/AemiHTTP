import Crypto
import Foundation
import HTTPCore
import HTTPQUIC
import HTTPServer
import HTTPTLS
// swift-format sorts case-sensitively, SwiftLint does not; they disagree on this pair.
// swiftlint:disable:next sorted_imports
import HTTPTestSupport
import HTTPTransport
import SwiftASN1
import Synchronization
import Testing
import X509

@testable import HTTPClient

@Suite("Portable QUIC v1 — Full HTTP/3 Client <-> HTTP/3 Server over Localhost UDP")
struct PortableQUICEndToEndTests {
    // Test certificates need unique serials. Avoid the upstream random initializer's TSan crash (as
    // `TestPKI` does): on the swift.org macOS toolchain it faults inside the sanitizer runtime in
    // `Certificate.SerialNumber.init(generator:)`.
    private static let serialSequence = Atomic<UInt64>(0)

    /// Generates an ephemeral self-signed ECDSA P-256 leaf cert for `localhost` in memory.
    static func makeSelfSignedIdentity(
        names: [GeneralName] = [
            .dnsName("localhost"), .ipAddress(ASN1OctetString(contentBytes: [127, 0, 0, 1]))
        ]
    ) throws -> (identity: TLSCertificateIdentity, certDER: [UInt8]) {
        let p256Key = P256.Signing.PrivateKey()
        let certKey = Certificate.PrivateKey(p256Key)
        let name = try DistinguishedName { CommonName("localhost") }
        let extensions = try Certificate.Extensions {
            SubjectAlternativeNames(names)
            BasicConstraints.isCertificateAuthority(maxPathLength: nil)
            KeyUsage(digitalSignature: true, keyCertSign: true)
            try ExtendedKeyUsage([.serverAuth])
        }
        let now = Date()
        let cert = try Certificate(
            version: .v3,
            serialNumber: Certificate.SerialNumber(
                serialSequence.wrappingAdd(1, ordering: .relaxed).oldValue + 1
            ),
            publicKey: certKey.publicKey,
            notValidBefore: now.addingTimeInterval(-60),
            notValidAfter: now.addingTimeInterval(3_600),
            issuer: name,
            subject: name,
            signatureAlgorithm: .ecdsaWithSHA256,
            extensions: extensions,
            issuerPrivateKey: certKey
        )
        var serializer = DER.Serializer()
        try serializer.serialize(cert)
        let der = serializer.serializedBytes
        let tlsKey = TLSPrivateKey.p256(p256Key)
        let identity = try TLSCertificateIdentity(certificateChainDER: [der], signer: tlsKey)
        return (identity, der)
    }

    struct H3TestResponder: HTTPResponder {
        func respond(
            to request: HTTPRequest, body: RequestBody, context _: RequestContext
        ) async -> ServerResponse {
            let bytes = await body.collect()
            if request.path == "/ping" {
                return ServerResponse(
                    HTTPResponse(status: .ok), body: Array("pong-from-portable-h3".utf8)
                )
            }
            if request.path == "/echo" {
                return ServerResponse(HTTPResponse(status: .created), body: bytes)
            }
            return ServerResponse(HTTPResponse(status: .notFound), body: [])
        }
    }

    /// A portable HTTP/3 server on an ephemeral localhost port and a client that trusts it.
    struct Fixture {
        let server: HTTPServer<ContinuousClock>
        let serverTask: Task<Void, Never>
        let client: HTTPClient
        let port: UInt16
        /// The server's certificate, for other clients to trust.
        let certificateDER: [UInt8]

        static func start(
            requestTimeout: Duration? = nil,
            addressValidation: QUICAddressValidation = .never
        ) async throws -> Self {
            let (identity, certDER) = try PortableQUICEndToEndTests.makeSelfSignedIdentity()
            let tcpTransport = try TransportFactory.make(
                {
                    #if os(Linux)
                        return TransportConfiguration(
                            host: "127.0.0.1", port: 0, backbone: .posixEpoll
                        )
                    #else
                        return TransportConfiguration(
                            host: "127.0.0.1", port: 0, backbone: .networkFramework
                        )
                    #endif
                }()
            )
            let quicServer = PortableQUICServerTransport(
                host: "127.0.0.1",
                port: 0,
                identity: identity,
                alpnProtocols: ["h3"],
                addressValidation: addressValidation
            )
            let server = HTTPServer(
                transport: tcpTransport,
                responder: H3TestResponder(),
                quicTransport: quicServer
            )
            let serverTask = Task { _ = try? await server.run() }

            var port: UInt16 = 0
            for _ in 0 ..< TestLivenessBudget.pollCount {
                port = quicServer.boundPort
                if port != 0 { break }
                try await Task.sleep(for: TestLivenessBudget.pollInterval)
            }
            guard port != 0 else {
                await server.shutdown(within: .milliseconds(200))
                serverTask.cancel()
                throw TransportError.closed
            }

            let anchors = try TLSTrustAnchors(rootsDER: [certDER])
            var clientConfig = HTTPClientConfiguration()
            clientConfig.preferredProtocols = [.http3]
            clientConfig.trustAnchors = anchors
            clientConfig.quicDialer = PortableQUICClientDialer(trustAnchors: anchors)
            if let requestTimeout { clientConfig.requestTimeout = requestTimeout }
            let client = HTTPClient(configuration: clientConfig)
            return Self(
                server: server,
                serverTask: serverTask,
                client: client,
                port: port,
                certificateDER: certDER
            )
        }

        func stop() async {
            await client.shutdown()
            await server.shutdown(within: .milliseconds(200))
            serverTask.cancel()
        }
    }

    @Test(
        "HTTPClient (PortableQUICClientDialer) speaks real HTTP/3 over UDP to HTTPServer (PortableQUICServerTransport)"
    )
    func fullPortableHTTP3ClientToServerOverUDP() async throws {
        let fixture = try await Fixture.start()
        let client = fixture.client
        let port = fixture.port
        do {
            // 1. GET over real localhost UDP QUIC v1 + HTTP/3
            let getRes = try await client.get("https://localhost:\(port)/ping")
            #expect(getRes.status == .ok)
            #expect(String(decoding: getRes.body, as: Unicode.UTF8.self) == "pong-from-portable-h3")

            // 2. Concurrent multiplexed POST (8 KiB multi-datagram) + GET on the SAME QUIC connection!
            let postReq = HTTPRequest(
                method: .post,
                scheme: "https",
                authority: "localhost:\(port)",
                path: "/echo"
            )
            let payload = Array(repeating: UInt8(0x58), count: 8_000)
            async let r1 = client.execute(postReq, body: payload)
            async let r2 = client.get("https://localhost:\(port)/ping")
            let (res1, res2) = try await (r1, r2)
            #expect(res1.status == .created)
            #expect(res1.body == payload)
            #expect(res2.status == .ok)
            #expect(String(decoding: res2.body, as: Unicode.UTF8.self) == "pong-from-portable-h3")
        }
        catch {
            await fixture.stop()
            throw error
        }
        await fixture.stop()
    }

    /// RFC 9000 §4.6: the server grants 100 concurrent request streams and must raise the count with
    /// MAX_STREAMS as requests finish; a client that honours the count stalls at request 101 otherwise.
    @Test("One connection serves far more sequential requests than the initial stream count")
    func sequentialRequestsOutliveTheInitialStreamCount() async throws {
        let fixture = try await Fixture.start(
            requestTimeout: TestLivenessBudget.scaled(.seconds(5))
        )
        do {
            for index in 0 ..< 250 {
                let response = try await fixture.client.get(
                    "https://localhost:\(fixture.port)/ping"
                )
                #expect(response.status == .ok, "request \(index)")
            }
        }
        catch {
            await fixture.stop()
            throw error
        }
        await fixture.stop()
    }

    /// A started portable server on an ephemeral loopback port, and a dialer that trusts it.
    private static func startedServer(
        names: [GeneralName]? = nil,
        idleTimeout: Duration = .seconds(30),
        admission: ConnectionAdmission? = nil
    ) async throws -> (server: PortableQUICServerTransport, dialer: PortableQUICClientDialer) {
        let (identity, certDER) =
            try names.map { try makeSelfSignedIdentity(names: $0) } ?? makeSelfSignedIdentity()
        let server = PortableQUICServerTransport(
            host: "127.0.0.1",
            port: 0,
            identity: identity,
            alpnProtocols: ["h3"],
            idleTimeout: idleTimeout
        )
        _ = try await server.start(admission: admission)
        let anchors = try TLSTrustAnchors(rootsDER: [certDER])
        return (server, PortableQUICClientDialer(trustAnchors: anchors))
    }

    /// RFC 9000 §10.1: a connection with no activity for the idle timeout is discarded, so abandoned
    /// sessions do not accumulate on the server.
    @Test("The server discards a session that stays idle past its idle timeout")
    func idleSessionsExpire() async throws {
        let (server, dialer) = try await Self.startedServer(idleTimeout: .milliseconds(300))
        let connection = try await dialer.connect(
            host: "127.0.0.1",
            port: server.boundPort,
            alpnProtocols: ["h3"]
        )
        #expect(server.activeSessionCount == 1)
        for _ in 0 ..< TestLivenessBudget.pollCount where server.activeSessionCount > 0 {
            try await Task.sleep(for: TestLivenessBudget.pollInterval)
        }
        #expect(server.activeSessionCount == 0)
        await connection.close(errorCode: 0)
        await server.shutdown()
    }

    /// Guards against the class of CVE-2025-4947 (verification skipped for IP-literal hosts).
    ///
    /// A QUIC client dialing an IP address must match it against the certificate's IP SANs.
    @Test(
        "The portable QUIC client refuses a certificate without the IP literal it dialed",
        arguments: [
            [GeneralName.dnsName("localhost")],
            [GeneralName.ipAddress(ASN1OctetString(contentBytes: [127, 0, 0, 2]))]
        ]
    )
    func ipLiteralMustMatchCertificate(names: [GeneralName]) async throws {
        let (server, dialer) = try await Self.startedServer(names: names)
        defer { Task { await server.shutdown() } }
        await #expect(throws: (any Error).self) {
            let connection = try await dialer.connect(
                host: "127.0.0.1",
                port: server.boundPort,
                alpnProtocols: ["h3"]
            )
            await connection.close(errorCode: 0)
        }
    }

    @Test("The portable QUIC client accepts a certificate whose IP SAN names the dialed address")
    func ipLiteralMatchingCertificateConnects() async throws {
        let (server, dialer) = try await Self.startedServer(
            names: [.ipAddress(ASN1OctetString(contentBytes: [127, 0, 0, 1]))]
        )
        let connection = try await dialer.connect(
            host: "127.0.0.1",
            port: server.boundPort,
            alpnProtocols: ["h3"]
        )
        await connection.close(errorCode: 0)
        await server.shutdown()
    }

    /// RFC 9000 §5.2.2: a refused connection is answered with CONNECTION_REFUSED.
    ///
    /// The client then fails at once instead of waiting out its handshake deadline. Found 2026-12-08:
    /// a client's abandoned connections held every per-client slot until their idle timeout, and
    /// each new connection's Initial was dropped without a word.
    @Test("A refused connection gets CONNECTION_REFUSED at once, not silence")
    func refusedConnectionIsToldSo() async throws {
        let (server, dialer) = try await Self.startedServer(
            admission: ConnectionAdmission(capacity: .init(total: 8, perHost: 1))
        )
        let first = try await dialer.connect(
            host: "127.0.0.1",
            port: server.boundPort,
            alpnProtocols: ["h3"]
        )
        let started = ContinuousClock.now
        await #expect(throws: QUICProtocolError.connectionClosed(errorCode: 0x02, reason: "")) {
            let second = try await dialer.connect(
                host: "127.0.0.1",
                port: server.boundPort,
                alpnProtocols: ["h3"]
            )
            await second.close(errorCode: 0)
        }
        #expect(
            ContinuousClock.now - started < .seconds(2), "the refusal was not answered promptly")
        await first.close(errorCode: 0)
        await server.shutdown()
    }
}
