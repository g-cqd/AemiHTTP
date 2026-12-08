//
//  QUICGoInteropTests.swift
//  HTTPClientTests
//
//  The portable QUIC stack against quic-go, both ways: quic-go's HTTP/3 client against our server
//  (with and without Retry), and our HTTP/3 client against quic-go's server. Both negotiate the
//  hybrid post-quantum group where ML-KEM is available. Skipped without a Go toolchain and module
//  cache (`QUICGoPeer`).
//

internal import HTTPCore
internal import HTTPTestSupport
internal import HTTPTransport
internal import Synchronization
import Testing

@testable internal import HTTPClient
@testable internal import HTTPQUIC
@testable internal import HTTPTLS

@Suite("QUIC interop with quic-go", .realNetwork, .serialized)
struct QUICGoInteropTests {
    static var peerAvailable: Bool { QUICGoPeer.executable != nil }

    @Test(
        "quic-go's HTTP/3 client gets every response from our server",
        .enabled(if: peerAvailable, "needs Go and the quic-go module"),
        arguments: [QUICAddressValidation.never, .always]
    )
    func quicGoClientAgainstOurServer(validation: QUICAddressValidation) async throws {
        let fixture = try await PortableQUICEndToEndTests.Fixture
            .start(addressValidation: validation)
        let report: QUICGoPeer.ClientReport
        do {
            report = try QUICGoPeer.get(
                "https://localhost:\(fixture.port)/ping",
                trusting: fixture.certificateDER,
                count: 20
            )
        }
        catch {
            await fixture.stop()
            throw error
        }
        await fixture.stop()
        #expect(report.errors.isEmpty, "\(report.errors)")
        #expect(report.ok == 20)
        #expect(report.proto == "HTTP/3.0")
        #expect(report.body == "pong-from-portable-h3")
        if TLSNamedGroup.isMLKEMAvailable {
            #expect(report.group == "X25519MLKEM768")
        }
    }

    @Test(
        "our HTTP/3 client gets every response from quic-go's server, post-quantum",
        .enabled(if: peerAvailable, "needs Go and the quic-go module")
    )
    func ourClientAgainstQuicGoServer() async throws {
        let server = try QUICGoPeer.Server()
        defer { server.stop() }
        let anchors = try TLSTrustAnchors(rootsDER: [server.certificateDER])
        let dialer = PortableQUICClientDialer(trustAnchors: anchors)

        let connection = try await dialer.connect(host: "127.0.0.1", port: server.port)
        let portable = try #require(connection as? PortableQUICClientConnection)
        let group = portable.core.withLock(\.tls.selectedGroup)
        await connection.close(errorCode: 0)
        if TLSNamedGroup.isMLKEMAvailable {
            #expect(group == .x25519MLKEM768)
        }

        var configuration = HTTPClientConfiguration()
        configuration.preferredProtocols = [.http3]
        configuration.trustAnchors = anchors
        configuration.quicDialer = dialer
        let client = HTTPClient(configuration: configuration)
        var failures: [String] = []
        for _ in 0 ..< 20 {
            do {
                let response = try await client.get("https://127.0.0.1:\(server.port)/")
                if response.status != .ok || response.httpVersion != .http3
                    || response.body != Array("interop".utf8)
                {
                    let version = String(describing: response.httpVersion)
                    failures.append("\(response.status) \(version)")
                }
            }
            catch {
                failures.append("\(error)")
            }
        }
        await client.shutdown()
        #expect(failures.isEmpty, "\(failures)")
    }
}
