//
//  QUICThirdPartyInteropTests.swift
//  HTTPClientTests
//
//  Third-party C QUIC/HTTP/3 interoperability for the portable QUIC stack:
//  - `curl --http3-only` (ngtcp2 + nghttp3) against our portable HTTP/3 server, with and without
//    Retry address validation (RFC 9000 §8.1.2).
//  - Our portable HTTP/3 client (`HTTPClient` + `PortableQUICClientDialer`) against `nginx`
//    (`http_v3_module`), verifying HTTP/3 responses and post-quantum X25519MLKEM768 negotiation.
//
//  Each scenario skips cleanly via `.enabled(if:)` when its external tool is not installed.
//

internal import Foundation
internal import HTTPCore
internal import HTTPTestSupport
internal import HTTPTransport
internal import Synchronization
import Testing

@testable internal import HTTPClient
@testable internal import HTTPQUIC
@testable internal import HTTPTLS

#if canImport(Darwin)
    internal import Darwin
#elseif canImport(Glibc)
    internal import Glibc
#endif

@Suite("QUIC interop with ngtcp2/curl and nginx", .realNetwork, .serialized)
struct QUICThirdPartyInteropTests {
    @Test(
        "curl --http3-only (ngtcp2) gets HTTP/3 200 from our portable server",
        .enabled(if: InteropTools.curlHTTP3 != nil, "needs curl built with HTTP/3 (ngtcp2/quiche)"),
        arguments: [QUICAddressValidation.never, .always]
    )
    func curlHTTP3AgainstOurServer(validation: QUICAddressValidation) async throws {
        let curl = try #require(InteropTools.curlHTTP3)
        let fixture = try await PortableQUICEndToEndTests.Fixture
            .start(addressValidation: validation)
        let caFile = FileManager.default.temporaryDirectory
            .appendingPathComponent("aemihttp-curl-h3-\(UUID().uuidString).pem")
        defer { try? FileManager.default.removeItem(at: caFile) }
        try Data(QUICGoPeer.pemCertificate(fixture.certificateDER).utf8).write(to: caFile)

        let output: String
        do {
            output = try InteropTools.run(
                curl,
                [
                    "-sS", "--http3-only", "--cacert", caFile.path,
                    "--max-time", "10",
                    "-w", "\nVERSION:%{http_version}\nCODE:%{http_code}\n",
                    "https://localhost:\(fixture.port)/ping"
                ],
                timeout: 30
            )
        }
        catch {
            await fixture.stop()
            throw error
        }
        await fixture.stop()
        #expect(output.contains("pong-from-portable-h3"), "unexpected body: \(output)")
        #expect(output.contains("VERSION:3"), "expected HTTP/3: \(output)")
        #expect(output.contains("CODE:200"), "expected 200: \(output)")
    }

    @Test(
        "our portable HTTP/3 client gets HTTP/3 200 from nginx (http_v3_module)",
        .enabled(if: InteropTools.nginxHTTP3 != nil, "needs nginx built with http_v3_module")
    )
    func ourClientAgainstNginxHTTP3() async throws {
        let nginx = try #require(InteropTools.nginxHTTP3)
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("aemihttp-nginx-h3-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        let pem = try DevTLSIdentity.selfSignedPEM(commonName: "localhost", key: .p256)
        let certPath = directory.appendingPathComponent("cert.pem").path
        let keyPath = directory.appendingPathComponent("key.pem").path
        try Data(pem.certificatePEM.utf8).write(to: URL(fileURLWithPath: certPath))
        try Data(pem.privateKeyPEM.utf8).write(to: URL(fileURLWithPath: keyPath))
        let identity = try TLSCertificateIdentity(
            certificateChainPEM: pem.certificatePEM,
            privateKeyPEM: pem.privateKeyPEM
        )
        let certDER = try #require(identity.certificateChainDER.first)

        let port = try Self.pickFreePort()
        let confPath = directory.appendingPathComponent("nginx.conf").path
        let conf = """
            worker_processes 1;
            pid \(directory.path)/nginx.pid;
            error_log \(directory.path)/error.log warn;
            events { worker_connections 256; }
            http {
                access_log off;
                client_body_temp_path \(directory.path)/body;
                proxy_temp_path \(directory.path)/proxy;
                fastcgi_temp_path \(directory.path)/fastcgi;
                uwsgi_temp_path \(directory.path)/uwsgi;
                scgi_temp_path \(directory.path)/scgi;
                server {
                    listen 127.0.0.1:\(port) quic reuseport;
                    ssl_certificate \(certPath);
                    ssl_certificate_key \(keyPath);
                    ssl_protocols TLSv1.3;
                    location = / {
                        default_type text/plain;
                        return 200 "nginx-h3-interop";
                    }
                }
            }
            """
        try Data(conf.utf8).write(to: URL(fileURLWithPath: confPath))

        let process = Process()
        process.executableURL = URL(fileURLWithPath: nginx)
        process.arguments = ["-p", directory.path, "-c", confPath, "-g", "daemon off;"]
        let stderr = Pipe()
        process.standardError = stderr
        process.standardOutput = Pipe()
        try process.run()
        defer {
            if process.isRunning {
                process.terminate()
                process.waitUntilExit()
            }
        }

        let anchors = try TLSTrustAnchors(rootsDER: [certDER])
        let probeDialer = PortableQUICClientDialer(
            trustAnchors: anchors,
            handshakeTimeout: .seconds(2)
        )
        let dialer = PortableQUICClientDialer(trustAnchors: anchors)

        // Give nginx a moment to bind its UDP socket, then probe with a short timeout.
        try await Task.sleep(for: .milliseconds(150))
        var negotiatedGroup: TLSNamedGroup?
        var lastConnectError: (any Error)?
        let deadline = ContinuousClock.now + .seconds(10)
        while ContinuousClock.now < deadline {
            do {
                let connection = try await probeDialer.connect(host: "127.0.0.1", port: port)
                if let portable = connection as? PortableQUICClientConnection {
                    negotiatedGroup = portable.core.withLock(\.tls.selectedGroup)
                }
                await connection.close(errorCode: 0)
                lastConnectError = nil
                break
            }
            catch {
                lastConnectError = error
                try await Task.sleep(for: .milliseconds(50))
            }
        }
        if let lastConnectError {
            let errLog =
                (try? String(contentsOfFile: "\(directory.path)/error.log", encoding: .utf8)) ?? ""
            Issue.record(
                "could not connect to nginx HTTP/3 on port \(port): \(lastConnectError)\n\(errLog)"
            )
            return
        }
        if TLSNamedGroup.isMLKEMAvailable {
            #expect(negotiatedGroup == .x25519MLKEM768)
        }

        let failures = await PortableQUICLoopback.verifyHTTP3Requests(
            url: "https://localhost:\(port)/",
            anchors: anchors,
            dialer: dialer,
            expectedBody: "nginx-h3-interop",
            count: 10
        )
        #expect(failures.isEmpty, "\(failures)")
    }

    /// Reserves an ephemeral loopback UDP port via the transport's own binder, then releases it
    /// so nginx can bind the same port.
    private static func pickFreePort() throws -> UInt16 {
        let (fd, port) = try PortableQUICServerTransport.bindUDPSocket(host: "127.0.0.1", port: 0)
        _ = close(fd)
        return port
    }
}
