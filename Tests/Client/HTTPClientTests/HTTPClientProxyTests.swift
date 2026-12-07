//
//  HTTPClientProxyTests.swift
//  HTTPClientTests
//
//  Proxies (ADR 0013): how one is written and chosen (curl's syntax and variables, Apple's system
//  settings and PAC, a bypass list), and connections through HTTP CONNECT and SOCKS5 proxies on
//  both TLS stacks, with credentials, absolute-form `http`, and the address filter's vetted target.
//

internal import HTTPCore
internal import HTTPTestSupport
internal import HTTPTransport
internal import Synchronization
import Testing

@testable internal import HTTPClient

#if canImport(Network) && canImport(Security)
    internal import Foundation
    internal import HTTPTLS
#endif

@Suite("HTTPClient — proxies")
struct HTTPClientProxyTests {
    private typealias Credentials = (user: String, password: String)

    @Test(
        "proxy URLs parse as curl writes them",
        arguments: [
            ("http://proxy.test:3128", ProxyHop(kind: .http, host: "proxy.test", port: 3_128)),
            ("proxy.test", ProxyHop(kind: .http, host: "proxy.test", port: 1_080)),
            ("socks5h://[::1]:1080/", ProxyHop(kind: .socks5, host: "::1", port: 1_080)),
            (
                "http://us%40r:p%3Ass@10.0.0.1:8080",
                ProxyHop(
                    kind: .http,
                    host: "10.0.0.1",
                    port: 8_080,
                    username: "us@r",
                    password: "p:ss"
                )
            )
        ]
    )
    func proxyURLParses(text: String, expected: ProxyHop) {
        #expect(ProxyHop(proxyURL: text) == expected)
    }

    @Test("TLS to the proxy itself, unknown schemes and port 0 are refused")
    func unsupportedProxyURLs() {
        #expect(ProxyHop(proxyURL: "https://proxy.test:443") == nil)
        #expect(ProxyHop(proxyURL: "ftp://proxy.test") == nil)
        #expect(ProxyHop(proxyURL: "http://proxy.test:0") == nil)
    }

    @Test("the bypass list matches names with their subdomains, IP literals, CIDR and *")
    func bypassListMatches() {
        let entries = "example.com, .internal.test,*.corp.test, 10.0.0.0/8, ::1,localhost:8080"
        let list = ProxyBypassList(list: entries)
        #expect(list.excludes(host: "example.com") && list.excludes(host: "API.example.com"))
        #expect(!list.excludes(host: "notexample.com"))
        #expect(list.excludes(host: "svc.internal.test") && list.excludes(host: "internal.test"))
        #expect(list.excludes(host: "a.corp.test"))
        #expect(list.excludes(host: "10.1.2.3") && !list.excludes(host: "11.1.2.3"))
        #expect(list.excludes(host: "[::1]") && list.excludes(host: "localhost"))
        #expect(ProxyBypassList(list: "*").excludes(host: "anything.test"))
    }

    @Test("the environment chooses as curl does: scheme, then all_proxy, never HTTP_PROXY")
    func environmentRoutes() throws {
        let secure = try HTTPOrigin(scheme: "https", authority: "api.example.com")
        let plain = try HTTPOrigin(scheme: "http", authority: "api.example.com")
        let bypassed = try HTTPOrigin(scheme: "https", authority: "svc.internal.test")
        let environment = ProxyEnvironment(variables: [
            "HTTPS_PROXY": "http://upper.test:1",
            "https_proxy": "http://lower.test:2",
            "HTTP_PROXY": "http://ignored.test:3",
            "ALL_PROXY": "socks5://all.test:4",
            "no_proxy": ".internal.test"
        ])
        #expect(try environment.route(for: secure)?.host == "lower.test")
        let fallback = ProxyHop(kind: .socks5, host: "all.test", port: 4)
        #expect(try environment.route(for: plain) == fallback)
        #expect(try environment.route(for: bypassed) == nil)
        #expect(try ProxyEnvironment(variables: [:]).route(for: secure) == nil)
        let unusable = ProxyEnvironment(variables: ["https_proxy": "https://tls.test"])
        #expect(throws: HTTPClientError.self) {
            try unusable.route(for: secure)
        }
    }

    #if canImport(CFNetwork)
        private static func systemRoute(
            _ settings: [String: Any],
            _ host: String
        ) async throws -> ProxyHop? {
            let dictionary = SystemProxySettings(dictionary: settings as CFDictionary)
            let router = ProxyRouter(systemSettings: dictionary)
            return try await router.route(for: try HTTPOrigin(scheme: "https", authority: host))
        }

        @Test("Apple's settings: an HTTPS proxy, its exceptions list, and an inline PAC script")
        func systemSettingsRoute() async throws {
            let manual: [String: Any] = [
                "HTTPSEnable": 1,
                "HTTPSProxy": "proxy.test",
                "HTTPSPort": 3_128,
                "ExceptionsList": ["*.internal.test"]
            ]
            let configured = ProxyHop(kind: .http, host: "proxy.test", port: 3_128)
            #expect(try await Self.systemRoute(manual, "api.example.com") == configured)
            #expect(try await Self.systemRoute(manual, "svc.internal.test") == nil)
            let lines = [
                "function FindProxyForURL(url, host) {",
                #"  if (shExpMatch(host, "*.internal.test")) return "DIRECT";"#,
                #"  if (host == "socks.example") return "SOCKS socks.test:1080";"#,
                #"  return "PROXY pac.test:8080; DIRECT";"#,
                "}"
            ]
            let script = lines.joined(separator: "\n")
            let pac: [String: Any] = [
                "ProxyAutoConfigEnable": 1,
                "ProxyAutoConfigJavaScript": script
            ]
            let pacHTTP = ProxyHop(kind: .http, host: "pac.test", port: 8_080)
            let pacSOCKS = ProxyHop(kind: .socks5, host: "socks.test", port: 1_080)
            #expect(try await Self.systemRoute(pac, "api.example.com") == pacHTTP)
            #expect(try await Self.systemRoute(pac, "socks.example") == pacSOCKS)
            #expect(try await Self.systemRoute(pac, "svc.internal.test") == nil)
        }

        @Test("Apple's settings: a PAC script at a file URL is fetched and evaluated")
        func systemSettingsPACFile() async throws {
            let name = "proxy-\(UInt64.random(in: 0 ... .max)).pac"
            let file = FileManager.default.temporaryDirectory.appendingPathComponent(name)
            let script = #"function FindProxyForURL(url, host) { return "PROXY file.test:9000"; }"#
            try script.write(to: file, atomically: true, encoding: .utf8)
            defer { try? FileManager.default.removeItem(at: file) }
            let settings: [String: Any] = [
                "ProxyAutoConfigEnable": 1,
                "ProxyAutoConfigURLString": file.absoluteString
            ]
            let expected = ProxyHop(kind: .http, host: "file.test", port: 9_000)
            #expect(try await Self.systemRoute(settings, "api.example.com") == expected)
        }
    #endif

    #if canImport(Network) && canImport(Security)
        private static func client(
            stack: HTTPClientTLSStack,
            pinning certificate: [UInt8],
            proxy: HTTPClientProxyPolicy,
            addressFilter: (@Sendable (IPAddress) -> Bool)? = nil
        ) throws -> HTTPClient {
            var configuration = HTTPClientConfiguration()
            configuration.tlsStack = stack
            configuration.trustAnchors = try TLSTrustAnchors(rootsDER: [certificate])
            configuration.proxy = proxy
            configuration.connectTimeout = .seconds(5)
            configuration.connectAddressFilter = addressFilter
            return HTTPClient(configuration: configuration)
        }

        @Test(
            "HTTPS reaches the origin through an HTTP CONNECT or SOCKS5 proxy, on both stacks",
            .realNetwork,
            .timeLimit(TestLivenessBudget.timeLimit(minutes: 1)),
            arguments: [TestProxy.Mode.http, .socks5],
            [HTTPClientTLSStack.platform, .portable]
        )
        func tunnelReachesOrigin(mode: TestProxy.Mode, stack: HTTPClientTLSStack) async throws {
            try await HTTPSTestServer.withServer { port, certificate in
                let name = HTTPSTestServer.proxiedName
                let expected = mode == .http ? "CONNECT \(name):\(port)" : "SOCKS5 \(name):\(port)"
                let withCredentials: [Credentials?] = [nil, (user: "agent", password: "s3cret")]
                for credentials in withCredentials {
                    let proxy = try await TestProxy.start(mode, credentials: credentials)
                    let client = try Self.client(
                        stack: stack,
                        pinning: certificate,
                        proxy: .server(proxy.hop)
                    )
                    let response = try await client.get("https://\(name):\(port)/")
                    #expect(response.status == .ok && response.body == Array("secure".utf8))
                    #expect(proxy.requests.withLock(\.self) == [expected])
                    await client.shutdown()
                    await proxy.stop()
                }
            }
        }

        @Test(
            "a proxy refusing the credentials fails the request; it never goes direct",
            .realNetwork,
            .timeLimit(TestLivenessBudget.timeLimit(minutes: 1)),
            arguments: [TestProxy.Mode.http, .socks5],
            [HTTPClientTLSStack.platform, .portable]
        )
        func refusedCredentialsFail(mode: TestProxy.Mode, stack: HTTPClientTLSStack) async throws {
            try await HTTPSTestServer.withServer { port, certificate in
                let proxy = try await TestProxy.start(
                    mode,
                    credentials: (user: "agent", password: "s3cret")
                )
                var hop = proxy.hop
                hop.password = "wrong"
                let client = try Self.client(
                    stack: stack,
                    pinning: certificate,
                    proxy: .server(hop)
                )
                let url = "https://\(HTTPSTestServer.proxiedName):\(port)/"
                await #expect(throws: HTTPClientError.self) {
                    _ = try await client.get(url)
                }
                await client.shutdown()
                await proxy.stop()
            }
        }

        @Test("http goes to an HTTP proxy in absolute-form, with its credentials", .realNetwork)
        func absoluteFormThroughHTTPProxy() async throws {
            let proxy = try await TestProxy.start(
                .http,
                credentials: (user: "agent", password: "s3cret")
            )
            var configuration = HTTPClientConfiguration()
            configuration.proxy = .server(proxy.hop)
            let client = HTTPClient(configuration: configuration)
            let response = try await client.get("http://origin.invalid/path?q=1")
            let echoed = String(decoding: response.body, as: Unicode.UTF8.self)
            #expect(echoed == "proxied:GET http://origin.invalid/path?q=1")
            await client.shutdown()
            await proxy.stop()
        }

        @Test(
            "the bypass list goes direct, and an address filter hands the proxy a vetted address",
            .realNetwork,
            .timeLimit(TestLivenessBudget.timeLimit(minutes: 1))
        )
        func bypassAndVettedTarget() async throws {
            // The portable stack only: Network.framework never proxies a loopback destination.
            try await HTTPSTestServer.withServer { port, certificate in
                let proxy = try await TestProxy.start(.http)
                let bypassing = try Self.client(
                    stack: .portable,
                    pinning: certificate,
                    proxy: .server(proxy.hop, bypass: ["localhost"])
                )
                #expect(try await bypassing.get("https://localhost:\(port)/").status == .ok)
                #expect(proxy.requests.withLock(\.self).isEmpty, "the bypassed origin went direct")
                await bypassing.shutdown()

                let vetting = try Self.client(
                    stack: .portable,
                    pinning: certificate,
                    proxy: .server(proxy.hop)
                ) { IPPrefixSet.nonGloballyRoutable.contains($0) }
                #expect(try await vetting.get("https://localhost:\(port)/").status == .ok)
                // `localhost` is resolved here: `::1` (nothing listens there), then `127.0.0.1`.
                let asked = proxy.requests.withLock(\.self)
                #expect(asked.last == "CONNECT 127.0.0.1:\(port)", "\(asked)")
                #expect(!asked.contains { $0.contains("localhost") }, "the proxy got the name")
                await vetting.shutdown()
                await proxy.stop()
            }
        }
    #endif
}
