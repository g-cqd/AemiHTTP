//
//  HTTPClientOpenSSLInteropTests.swift
//  HTTPClientTests
//
//  The portable TLS client against OpenSSL's own server rather than this package's: resumption
//  tested only against our server could pass with a binder or key-schedule mistake both sides
//  share. `openssl s_server -www` reports, in the page it serves, whether the session was new or
//  reused, so OpenSSL itself attests that the second connection resumed (RFC 8446 §2.2).
//

internal import Foundation
internal import HTTPCore
internal import HTTPTLS
// swift-format sorts case-sensitively, SwiftLint does not; they disagree on this pair.
// swiftlint:disable:next sorted_imports
internal import HTTPTestSupport
import Testing

@testable internal import HTTPClient

@Suite("HTTPClient — portable TLS against OpenSSL s_server", .realNetwork, .serialized)
struct HTTPClientOpenSSLInteropTests {
    @Test(
        "the second connection resumes the first's session, as OpenSSL reports it",
        .enabled(if: InteropTools.opensslThree != nil),
        .timeLimit(TestLivenessBudget.timeLimit(minutes: 1))
    )
    func resumesWithOpenSSL() async throws {
        let openssl = try #require(InteropTools.opensslThree)
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("aemihttp-resume-\(UInt64.random(in: 0 ... .max))")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let certificate = directory.appendingPathComponent("cert.pem").path
        let key = directory.appendingPathComponent("key.pem").path
        _ = try InteropTools.run(
            openssl,
            [
                "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                "-keyout", key, "-out", certificate, "-days", "1", "-subj", "/CN=localhost",
                "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
                "-addext", "extendedKeyUsage=serverAuth"
            ],
            timeout: 30
        )
        let server = try InteropClient(
            openssl,
            [
                "s_server", "-accept", "127.0.0.1:0", "-cert", certificate, "-key", key,
                "-tls1_3", "-www", "-num_tickets", "2"
            ]
        )
        defer { server.terminate() }
        // `ACCEPT 127.0.0.1:<port>`: s_server names the port it bound.
        #expect(server.awaitOutput(containing: "ACCEPT 127.0.0.1:", seconds: 15))
        let lines = server.transcript().split(whereSeparator: \.isNewline)
        let banner = lines.first { $0.hasPrefix("ACCEPT ") }
        let digits = banner.map { $0.reversed().prefix(while: \.isNumber).reversed() }
        let port = try #require(digits.flatMap { UInt16(String($0)) }, "\(server.transcript())")

        var configuration = HTTPClientConfiguration()
        configuration.tlsStack = .portable
        configuration.preferredProtocols = [.http1_1]
        configuration.trustAnchors = try TLSTrustAnchors(
            pemBundle: String(contentsOfFile: certificate, encoding: .utf8)
        )
        let client = HTTPClient(configuration: configuration)
        let first = try await client.get("https://localhost:\(port)/")
        let second = try await client.get("https://localhost:\(port)/")
        let firstPage = String(decoding: first.body, as: Unicode.UTF8.self)
        let secondPage = String(decoding: second.body, as: Unicode.UTF8.self)
        #expect(firstPage.contains("New, TLSv1.3"), "\(firstPage.prefix(400))")
        #expect(secondPage.contains("Reused, TLSv1.3"), "\(secondPage.prefix(400))")
        await client.shutdown()
    }
}
