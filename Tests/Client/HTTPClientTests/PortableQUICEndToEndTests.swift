import Crypto
import Foundation
import HTTPCore
import HTTPQUIC
import HTTPServer
import HTTPTLS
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
    private static func makeSelfSignedIdentity() throws -> (
        identity: TLSCertificateIdentity, certDER: [UInt8]
    ) {
        let p256Key = P256.Signing.PrivateKey()
        let certKey = Certificate.PrivateKey(p256Key)
        let name = try DistinguishedName { CommonName("localhost") }
        let extensions = try Certificate.Extensions {
            SubjectAlternativeNames([
                .dnsName("localhost"), .ipAddress(ASN1OctetString(contentBytes: [127, 0, 0, 1]))
            ])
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

    @Test(
        "HTTPClient (PortableQUICClientDialer) speaks real HTTP/3 over UDP to HTTPServer (PortableQUICServerTransport)"
    )
    func fullPortableHTTP3ClientToServerOverUDP() async throws {
        let (identity, certDER) = try Self.makeSelfSignedIdentity()
        let tcpTransport = try TransportFactory.make(
            {
                #if os(Linux)
                    return TransportConfiguration(host: "127.0.0.1", port: 0, backbone: .posixEpoll)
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
            alpnProtocols: ["h3"]
        )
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
        let server = HTTPServer(
            transport: tcpTransport,
            responder: H3TestResponder(),
            quicTransport: quicServer
        )
        let serverTask = Task { try? await server.run() }

        var port: UInt16 = 0
        for _ in 0 ..< 200 {
            port = quicServer.boundPort
            if port != 0 { break }
            try await Task.sleep(for: .milliseconds(10))
        }
        try #require(port != 0)

        let anchors = try TLSTrustAnchors(rootsDER: [certDER])
        var clientConfig = HTTPClientConfiguration()
        clientConfig.preferredProtocols = [.http3]
        clientConfig.trustAnchors = anchors
        clientConfig.quicDialer = PortableQUICClientDialer(trustAnchors: anchors)
        let client = HTTPClient(configuration: clientConfig)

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
            await client.shutdown()
            await server.shutdown(within: .milliseconds(200))
            serverTask.cancel()
            throw error
        }
        await client.shutdown()
        await server.shutdown(within: .milliseconds(200))
        serverTask.cancel()
    }
}
