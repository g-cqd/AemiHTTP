//
//  ServiceStackTLSTests.swift
//  HTTPProxyTests
//
//  Gap G1 tests: HTTPS listeners in `ServiceStack.SiteSpec`, `ServiceStackTLS`, and
//  `ServiceStackRuntime` (both PEM cert+key and PKCS#12, ALPN `h2` + `http/1.1`).
//

import Foundation
import HTTPClient
import HTTPCore
import HTTPProxy
import HTTPServer
import HTTPTLS
// swift-format sorts case-sensitively, SwiftLint does not; they disagree on this pair.
// swiftlint:disable:next sorted_imports
import HTTPTestSupport
import HTTPTransport
import Testing

@Suite("ServiceStack TLS listener configuration & HTTPS proxy", .realNetwork, .serialized)
struct ServiceStackTLSTests {
    @Test("SiteSpec decodes PEM and PKCS#12 TLS blocks and stays backwards-compatible when omitted")
    func jsonDecoding() throws {
        let json = """
            {
                "sites": [
                    {
                        "name": "cleartext",
                        "port": 8080,
                        "upstreams": ["http://127.0.0.1:4200"]
                    },
                    {
                        "name": "pem-site",
                        "port": 8443,
                        "upstreams": ["http://127.0.0.1:4200"],
                        "tls": {
                            "certPath": "/tmp/app.example.test.pem",
                            "keyPath": "/tmp/app.example.test-key.pem"
                        }
                    },
                    {
                        "name": "p12-site",
                        "port": 8444,
                        "upstreams": ["http://127.0.0.1:4200"],
                        "tls": {
                            "pkcs12Path": "/tmp/app.example.test.p12",
                            "pkcs12PassphraseEnv": "APP_TLS_PASS",
                            "alpn": ["http/1.1"]
                        }
                    }
                ]
            }
            """
        let stack = try JSONDecoder().decode(ServiceStack.self, from: Data(json.utf8))
        #expect(stack.sites.count == 3)
        #expect(stack.sites[0].tls == nil)
        #expect(stack.sites[1].tls?.certPath == "/tmp/app.example.test.pem")
        #expect(stack.sites[1].tls?.keyPath == "/tmp/app.example.test-key.pem")
        #expect(stack.sites[1].tls?.alpn == ["h2", "http/1.1"])
        #expect(stack.sites[2].tls?.pkcs12Path == "/tmp/app.example.test.p12")
        #expect(stack.sites[2].tls?.pkcs12PassphraseEnv == "APP_TLS_PASS")
        #expect(stack.sites[2].tls?.alpn == ["http/1.1"])
    }

    @Test("ServiceStackTLS rejects incomplete, conflicting, or unreadable TLS specs")
    func validationRejectsMalformedSpecs() {
        let invalidSpecs: [ServiceStack.TLSSpec] = [
            ServiceStack.TLSSpec(),
            ServiceStack.TLSSpec(certPath: "/tmp/only-cert.pem"),
            ServiceStack.TLSSpec(keyPath: "/tmp/only-key.pem"),
            ServiceStack.TLSSpec(
                certPath: "/tmp/cert.pem",
                keyPath: "/tmp/key.pem",
                pkcs12Path: "/tmp/id.p12"
            ),
            ServiceStack.TLSSpec(
                certPath: "/tmp/cert.pem",
                keyPath: "/tmp/key.pem",
                alpn: []
            )
        ]
        for spec in invalidSpecs {
            #expect(throws: ServiceStackTLS.LoadError.self) {
                try ServiceStackTLS.validate(spec)
            }
        }
        #expect(throws: ServiceStackTLS.LoadError.self) {
            _ = try ServiceStackTLS.load(
                ServiceStack.TLSSpec(
                    certPath: "/nonexistent/app.example.test.pem",
                    keyPath: "/nonexistent/app.example.test-key.pem"
                )
            )
        }
    }

    #if canImport(Network) || HTTP_PORTABLE_TLS
        @Test("ServiceStackRuntime serves HTTPS over HTTP/2 from PEM cert+key and proxies upstream")
        func httpsReverseProxyFromPEM() async throws {
            try await Self.verifyHTTPSProxy { dir in
                let pem = try DevTLSIdentity.selfSignedPEM(commonName: "localhost", key: .p256)
                let certURL = dir.appendingPathComponent("cert.pem")
                let keyURL = dir.appendingPathComponent("key.pem")
                try Data(pem.certificatePEM.utf8).write(to: certURL)
                try Data(pem.privateKeyPEM.utf8).write(to: keyURL)
                let certDER = try Self.pemToDER(pem.certificatePEM)
                let spec = ServiceStack.TLSSpec(certPath: certURL.path, keyPath: keyURL.path)
                return (spec, certDER)
            }
        }
    #endif

    #if canImport(Network)
        @Test("ServiceStackRuntime serves HTTPS over HTTP/2 from a PKCS#12 bundle")
        func httpsReverseProxyFromPKCS12() async throws {
            try await Self.verifyHTTPSProxy { dir in
                let (tls, certDER) = try DevTLSIdentity.selfSignedWithCertificate(
                    commonName: "localhost"
                )
                let p12URL = dir.appendingPathComponent("identity.p12")
                try Data(tls.pkcs12).write(to: p12URL)
                let spec = ServiceStack.TLSSpec(
                    pkcs12Path: p12URL.path,
                    pkcs12Passphrase: tls.passphrase
                )
                return (spec, certDER)
            }
        }
    #endif

    #if canImport(Network) || HTTP_PORTABLE_TLS
        /// Starts a cleartext backend + an HTTPS `ServiceStackRuntime` site built from `makeTLS`,
        /// sends a request through `HTTPClient`, and verifies HTTP/2 over TLS and proxied body.
        private static func verifyHTTPSProxy(
            makeTLS: (URL) throws -> (spec: ServiceStack.TLSSpec, certDER: [UInt8])
        ) async throws {
            let dir = FileManager.default.temporaryDirectory
                .appendingPathComponent("ah-stack-tls-\(UUID().uuidString)")
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            defer { try? FileManager.default.removeItem(at: dir) }

            let (tlsSpec, certDER) = try makeTLS(dir)

            #if canImport(Darwin)
                let backendBackbone: TransportBackbone = .posixKqueue
            #else
                let backendBackbone: TransportBackbone = .posixEpoll
            #endif
            let backendTransport = try TransportFactory.make(
                TransportConfiguration(host: "127.0.0.1", port: 0, backbone: backendBackbone)
            )
            let backend = HTTPServer(
                transport: backendTransport,
                responder: ClosureResponder { request, _, _ in
                    ServerResponse(
                        HTTPResponse(status: .ok),
                        body: Array("proxied:\(request.path)".utf8)
                    )
                }
            )
            let backendTask = Task { try? await backend.run() }
            var backendPort: UInt16 = 0
            for _ in 0 ..< 200 {
                backendPort = backendTransport.boundPort
                if backendPort != 0 { break }
                try await Task.sleep(for: .milliseconds(10))
            }
            try #require(backendPort != 0)
            defer {
                Task {
                    await backend.shutdown(within: .milliseconds(200))
                    backendTask.cancel()
                }
            }

            let runtime = ServiceStackRuntime { _ in
                // Quiet during tests.
            }
            let stack = ServiceStack(sites: [
                ServiceStack.SiteSpec(
                    name: "https-proxy",
                    host: "127.0.0.1",
                    port: 0,
                    upstreams: ["http://127.0.0.1:\(backendPort)"],
                    tls: tlsSpec
                )
            ])
            try await runtime.apply(stack)
            defer { Task { await runtime.shutdown(within: .milliseconds(300)) } }

            var proxyPort: UInt16 = 0
            for _ in 0 ..< 200 {
                proxyPort = await runtime.boundPorts()["https-proxy"] ?? 0
                if proxyPort != 0 { break }
                try await Task.sleep(for: .milliseconds(10))
            }
            try #require(proxyPort != 0)

            var clientConfig = HTTPClientConfiguration()
            clientConfig.tlsStack = .portable
            clientConfig.trustAnchors = try TLSTrustAnchors(rootsDER: [certDER])
            let client = HTTPClient(configuration: clientConfig)
            let response = try await client.get("https://localhost:\(proxyPort)/hello")
            await client.shutdown()

            #expect(response.status == .ok)
            #expect(response.httpVersion == .http2)
            #expect(response.body == Array("proxied:/hello".utf8))
        }

        private static func pemToDER(_ pem: String) throws -> [UInt8] {
            let b64 = pem.split(separator: "\n")
                .filter { !$0.hasPrefix("-----") }
                .joined()
            let data = try #require(Data(base64Encoded: b64))
            return [UInt8](data)
        }
    #endif
}
