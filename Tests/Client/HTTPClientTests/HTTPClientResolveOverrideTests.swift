//
//  HTTPClientResolveOverrideTests.swift
//  HTTPClientTests
//
//  Gaps G4 + G11 tests: `HTTPClientConfiguration.resolveOverrides` (`--resolve`-style connect
//  address override) dials the mapped IP while preserving the logical hostname for TLS SNI,
//  certificate SAN verification, the HTTP `Host` header, and QUIC/HTTP/3.
//

import Foundation
import HTTPClient
import HTTPCore
import HTTPQUIC
import HTTPServer
import HTTPTLS
// swift-format sorts case-sensitively, SwiftLint does not; they disagree on this pair.
// swiftlint:disable:next sorted_imports
import HTTPTestSupport
import HTTPTransport
import Testing

@Suite("HTTPClient — connect-address resolveOverrides (G4/G11)", .realNetwork, .serialized)
struct HTTPClientResolveOverrideTests {
    @Test("resolveConnectHost matches host:port before host, case-insensitively")
    func lookupPrecedence() {
        let overrides = [
            "App.Example.Test": "203.0.113.10",
            "app.example.test:8443": "203.0.113.20"
        ]
        #expect(
            HTTPClientConfiguration.resolveConnectHost(
                host: "app.example.test",
                port: 8_443,
                overrides: overrides
            ) == "203.0.113.20"
        )
        #expect(
            HTTPClientConfiguration.resolveConnectHost(
                host: "APP.EXAMPLE.TEST",
                port: 443,
                overrides: overrides
            ) == "203.0.113.10"
        )
        #expect(
            HTTPClientConfiguration.resolveConnectHost(
                host: "other.example.test",
                port: 443,
                overrides: overrides
            ) == "other.example.test"
        )
    }

    #if canImport(Network) && canImport(Security)
        @Test(
            "HTTPS client dials mapped IP while verifying logical SNI and sending logical Host",
            arguments: [HTTPClientTLSStack.portable, .platform]
        )
        func httpsDialsOverrideIPWithLogicalSNI(stack: HTTPClientTLSStack) async throws {
            let (tls, certDER) = try DevTLSIdentity.selfSignedWithCertificate(
                commonName: "app.example.test",
                applicationProtocols: ["h2", "http/1.1"],
                extraDNSNames: ["app.example.test"]
            )
            let transport = NetworkFrameworkTransport(
                configuration: TransportConfiguration(
                    host: "127.0.0.1",
                    port: 0,
                    backbone: .networkFramework,
                    tls: tls
                )
            )
            let server = HTTPServer(
                transport: transport,
                responder: ClosureResponder { request, _, _ in
                    let authority = request.authority ?? request.headerFields[.host] ?? ""
                    return ServerResponse(HTTPResponse(status: .ok), body: Array(authority.utf8))
                }
            )
            let serverTask = Task { try? await server.run() }
            var port: UInt16 = 0
            for _ in 0 ..< 200 {
                port = transport.boundPort
                if port != 0 { break }
                try await Task.sleep(for: .milliseconds(10))
            }
            try #require(port != 0)
            defer {
                Task {
                    await server.shutdown(within: .milliseconds(200))
                    serverTask.cancel()
                }
            }

            var config = HTTPClientConfiguration()
            config.tlsStack = stack
            config.trustAnchors = try TLSTrustAnchors(rootsDER: [certDER])
            config.resolveOverrides = ["app.example.test:\(port)": "127.0.0.1"]
            let client = HTTPClient(configuration: config)
            let response = try await client.get("https://app.example.test:\(port)/check")
            await client.shutdown()

            #expect(response.status == .ok)
            #expect(response.httpVersion == .http2)
            let echoed = String(bytes: response.body, encoding: .utf8) ?? ""
            #expect(echoed.hasPrefix("app.example.test"))
        }
    #endif

    @Test("HTTP/3 default portable QUIC client dials mapped IP while verifying logical SNI")
    func http3DialsOverrideIPWithLogicalSNI() async throws {
        let pem = try DevTLSIdentity.selfSignedPEM(commonName: "app.example.test", key: .p256)
        let identity = try TLSCertificateIdentity(
            certificateChainPEM: pem.certificatePEM,
            privateKeyPEM: pem.privateKeyPEM
        )
        let certDER = try #require(identity.certificateChainDER.first)

        let quic = PortableQUICServerTransport(
            host: "127.0.0.1",
            port: 0,
            identity: identity,
            alpnProtocols: ["h3"]
        )
        #if canImport(Darwin)
            let tcpBackbone: TransportBackbone = .posixKqueue
        #else
            let tcpBackbone: TransportBackbone = .posixEpoll
        #endif
        let tcp = try TransportFactory.make(
            TransportConfiguration(host: "127.0.0.1", port: 0, backbone: tcpBackbone)
        )
        let server = HTTPServer(
            transport: tcp,
            responder: ClosureResponder { request, _, _ in
                let authority = request.authority ?? request.headerFields[.host] ?? ""
                return ServerResponse(HTTPResponse(status: .ok), body: Array(authority.utf8))
            },
            quicTransport: quic
        )
        let serverTask = Task { try? await server.run() }
        var port: UInt16 = 0
        for _ in 0 ..< 200 {
            port = quic.boundPort
            if port != 0 { break }
            try await Task.sleep(for: .milliseconds(10))
        }
        try #require(port != 0)
        defer {
            Task {
                await server.shutdown(within: .milliseconds(200))
                serverTask.cancel()
            }
        }

        var config = HTTPClientConfiguration()
        config.preferredProtocols = [.http3]
        config.trustAnchors = try TLSTrustAnchors(rootsDER: [certDER])
        config.resolveOverrides = ["app.example.test": "127.0.0.1"]
        let client = HTTPClient(configuration: config)
        let response = try await client.get("https://app.example.test:\(port)/h3")
        await client.shutdown()

        #expect(response.status == .ok)
        #expect(response.httpVersion == .http3)
        let echoed = String(bytes: response.body, encoding: .utf8) ?? ""
        #expect(echoed.hasPrefix("app.example.test"))
    }
}
