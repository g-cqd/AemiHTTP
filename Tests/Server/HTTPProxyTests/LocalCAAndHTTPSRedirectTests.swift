//
//  LocalCAAndHTTPSRedirectTests.swift
//  HTTPProxyTests
//
//  Gaps G2 + G10 tests:
//  - `LocalAuthority` persists a root CA, validates SAN hostnames (rejecting injection), issues
//    and caches leaf certificates for arbitrary DNS + IP SANs, and serves live HTTPS/HTTP/2
//    through `ServiceStackRuntime` verified against the persisted `root.pem`.
//  - `HTTPSRedirectResponder` and `SiteSpec.redirectHTTPPort` redirect cleartext HTTP to HTTPS
//    with `308 Permanent Redirect`, preserving host/path/query and rejecting malformed `Host`
//    headers (CWE-113).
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

@Suite("LocalAuthority CA & HTTP->HTTPS redirect (G2/G10)", .realNetwork, .serialized)
struct LocalCAAndHTTPSRedirectTests {
    @Test("G2: LocalAuthority persists root CA, caches issued leaves, and rejects SAN injection")
    func localAuthorityRootLeafCachingAndValidation() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("ah-local-ca-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }

        let authority = LocalAuthority(directory: dir)
        let root1 = try authority.ensureRootCA()
        let rootBytes1 = try Data(contentsOf: URL(fileURLWithPath: root1.certificatePath))
        let root2 = try authority.ensureRootCA()
        let rootBytes2 = try Data(contentsOf: URL(fileURLWithPath: root2.certificatePath))
        #expect(root1 == root2)
        #expect(rootBytes1 == rootBytes2, "root CA must be persisted and reused")

        // Issue a leaf for DNS + IP SANs, then confirm cache hit returns identical leaf bytes.
        let leaf1 = try authority.issueLeaf(hosts: ["app.example.test", "127.0.0.1"])
        let leafBytes1 = try Data(contentsOf: URL(fileURLWithPath: leaf1.certificateChainPath))
        let leaf2 = try authority.issueLeaf(hosts: ["127.0.0.1", "APP.EXAMPLE.TEST"])
        let leafBytes2 = try Data(contentsOf: URL(fileURLWithPath: leaf2.certificateChainPath))
        #expect(leaf1 == leaf2)
        #expect(leafBytes1 == leafBytes2, "matching host set should reuse cached leaf")

        // Reject SAN-injection / invalid host inputs.
        for badHost in [
            "", "app.example.test,DNS:evil.test", "foo bar", "bad\nline", "-leading.test",
            "host/path"
        ] {
            #expect(throws: LocalAuthority.AuthorityError.self) {
                _ = try authority.issueLeaf(hosts: [badHost])
            }
        }
    }

    @Test("G10: HTTPSRedirectResponder redirects cleanly, omits :443, and rejects bad Host headers")
    func httpsRedirectUnitChecks() async {
        let defaultPort = HTTPSRedirectResponder(httpsPort: 443)
        var headers = HTTPFields()
        _ = headers.setValue("app.example.test:80", for: .host)
        let req = HTTPRequest(
            method: .post,
            path: "/api/items?a=1",
            headerFields: headers
        )
        let resp = await defaultPort.respond(
            to: req,
            body: .collected([]),
            context: RequestContext()
        )
        #expect(resp.head.status == .permanentRedirect)
        #expect(resp.head.headerFields[.location] == "https://app.example.test/api/items?a=1")

        let customPort = HTTPSRedirectResponder(httpsPort: 8_443)
        let resp2 = await customPort.respond(
            to: req,
            body: .collected([]),
            context: RequestContext()
        )
        #expect(resp2.head.headerFields[.location] == "https://app.example.test:8443/api/items?a=1")

        // Malformed / injection Host headers must return 400 Bad Request (CWE-113).
        for evilHost in ["user@evil.test", "a/b", "host?q", "host#frag"] {
            var bad = HTTPFields()
            _ = bad.setValue(evilHost, for: .host)
            let badReq = HTTPRequest(method: .get, path: "/", headerFields: bad)
            let badResp = await defaultPort.respond(
                to: badReq,
                body: .collected([]),
                context: RequestContext()
            )
            #expect(badResp.head.status == .badRequest, "should reject evil Host '\(evilHost)'")
        }
        // CR/LF is also rejected directly even when passed via `request.authority`.
        let crlfReq = HTTPRequest(
            method: .get,
            authority: "app.example.test\r\nX-Injected: 1",
            path: "/"
        )
        let crlfResp = await defaultPort.respond(
            to: crlfReq,
            body: .collected([]),
            context: RequestContext()
        )
        #expect(crlfResp.head.status == .badRequest)

        // When allowedHosts is configured, unrecognized Host headers return 421 Misdirected Request (CWE-601).
        let restricted = HTTPSRedirectResponder(
            httpsPort: 443,
            allowedHosts: ["app.example.test"]
        )
        let okRestricted = await restricted.respond(
            to: req,
            body: .collected([]),
            context: RequestContext()
        )
        #expect(okRestricted.head.status == .permanentRedirect)

        var evilHeaders = HTTPFields()
        _ = evilHeaders.setValue("phishing.example", for: .host)
        let evilReq = HTTPRequest(method: .get, path: "/login", headerFields: evilHeaders)
        let rejected = await restricted.respond(
            to: evilReq,
            body: .collected([]),
            context: RequestContext()
        )
        #expect(rejected.head.status == .misdirectedRequest)
    }

    #if canImport(Network) || HTTP_PORTABLE_TLS
        @Test(
            "G2 + G10: ServiceStackRuntime serves local-CA HTTPS and companion HTTP->HTTPS redirect"
        )
        func endToEndLocalCAAndRedirect() async throws {
            let caDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("ah-local-stack-\(UUID().uuidString)")
            defer { try? FileManager.default.removeItem(at: caDir) }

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
                        body: Array("local-ca:\(request.path)".utf8)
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
                    name: "local-tls",
                    host: "127.0.0.1",
                    port: 0,
                    upstreams: ["http://127.0.0.1:\(backendPort)"],
                    tls: ServiceStack.TLSSpec(
                        localHosts: ["app.example.test", "127.0.0.1"],
                        localCADirectory: caDir.path
                    ),
                    redirectHTTPPort: 0
                )
            ])
            try await runtime.apply(stack)
            defer { Task { await runtime.shutdown(within: .milliseconds(300)) } }

            var httpsPort: UInt16 = 0
            var httpPort: UInt16 = 0
            for _ in 0 ..< 200 {
                httpsPort = await runtime.boundPorts()["local-tls"] ?? 0
                httpPort = await runtime.boundRedirectPorts()["local-tls"] ?? 0
                if httpsPort != 0, httpPort != 0 { break }
                try await Task.sleep(for: .milliseconds(10))
            }
            try #require(httpsPort != 0)
            try #require(httpPort != 0)

            // 1. Plain HTTP hits redirect listener -> 308 to https://app.example.test:<httpsPort>/hello.
            var noRedirectConfig = HTTPClientConfiguration()
            noRedirectConfig.resolveOverrides = ["app.example.test:\(httpPort)": "127.0.0.1"]
            let plainClient = HTTPClient(configuration: noRedirectConfig)
            let plainReq = HTTPRequest(
                method: .get,
                scheme: "http",
                authority: "app.example.test:\(httpPort)",
                path: "/hello?x=1"
            )
            let redirectResp = try await plainClient.openResponse(plainReq)
            #expect(redirectResp.status == .permanentRedirect)
            #expect(
                redirectResp.headerFields[.location]
                    == "https://app.example.test:\(httpsPort)/hello?x=1"
            )
            await redirectResp.cancel()
            await plainClient.shutdown()

            // 2. HTTPS client trusting ONLY the persisted local root CA validates the issued leaf!
            let rootPEM = try String(
                contentsOf: caDir.appendingPathComponent("root.pem"),
                encoding: .utf8
            )
            let b64 = rootPEM.split(separator: "\n").filter { !$0.hasPrefix("-----") }.joined()
            let rootDER = try [UInt8](#require(Data(base64Encoded: b64)))

            var tlsClientConfig = HTTPClientConfiguration()
            tlsClientConfig.tlsStack = .portable
            tlsClientConfig.trustAnchors = try TLSTrustAnchors(rootsDER: [rootDER])
            tlsClientConfig.resolveOverrides = ["app.example.test:\(httpsPort)": "127.0.0.1"]
            let tlsClient = HTTPClient(configuration: tlsClientConfig)
            let httpsResp = try await tlsClient.get("https://app.example.test:\(httpsPort)/hello")
            await tlsClient.shutdown()
            #expect(httpsResp.status == .ok)
            #expect(httpsResp.httpVersion == .http2)
            #expect(httpsResp.body == Array("local-ca:/hello".utf8))
        }
    #endif
}
