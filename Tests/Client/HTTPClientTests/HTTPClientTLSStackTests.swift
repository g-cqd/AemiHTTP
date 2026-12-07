//
//  HTTPClientTLSStackTests.swift
//  HTTPClientTests
//
//  The client's two TLS stacks against one local HTTPS server that trusts nobody's roots but its
//  own self-signed certificate: the platform stack (Network.framework + SecTrust) and the portable
//  TLS 1.3 client must both reach it when pinned to that certificate, both refuse it otherwise, and
//  only the platform stack reaches a TLS 1.2-only server (ADR 0012).
//

#if canImport(Network) && canImport(Security)

    internal import HTTPClient
    internal import HTTPCore
    internal import HTTPServer
    internal import HTTPTestSupport
    internal import HTTPTLS
    internal import HTTPTransport
    internal import Synchronization
    import Testing

    @Suite("HTTPClient — platform and portable TLS stacks", .realNetwork, .serialized)
    struct HTTPClientTLSStackTests {
        /// One identity per process: minting it shells out to `openssl`.
        private static let identity = Mutex<(tls: TransportTLS, certificateDER: [UInt8])?>(nil)

        private static func serverIdentity() throws -> (
            tls: TransportTLS, certificateDER: [UInt8]
        ) {
            if let cached = identity.withLock(\.self) {
                return cached
            }
            let fresh = try DevTLSIdentity.selfSignedWithCertificate()
            identity.withLock { $0 = fresh }
            return fresh
        }

        private static func withServer(
            maxVersion: TLSVersion = .tlsV13,
            _ body: @Sendable (UInt16, [UInt8]) async throws -> Void
        ) async throws {
            var (tls, certificate) = try serverIdentity()
            tls.minVersion = .tlsV12
            tls.maxVersion = maxVersion
            let transport = try TransportFactory.make(
                TransportConfiguration(
                    host: "127.0.0.1",
                    port: 0,
                    backbone: .networkFramework,
                    tls: tls
                )
            )
            let server = HTTPServer(
                transport: transport,
                responder: ClosureResponder { _, _, _ in
                    ServerResponse(HTTPResponse(status: .ok), body: Array("secure".utf8))
                }
            )
            let runTask = Task { try? await server.run() }
            var port: UInt16 = 0
            for _ in 0 ..< 400 where port == 0 {
                port = transport.boundPort
                if port == 0 { try await Task.sleep(for: .milliseconds(5)) }
            }
            try #require(port != 0)
            do {
                try await body(port, certificate)
            }
            catch {
                await server.shutdown(within: .milliseconds(100))
                runTask.cancel()
                throw error
            }
            await server.shutdown(within: .milliseconds(100))
            runTask.cancel()
        }

        private static func client(
            stack: HTTPClientTLSStack,
            pinning certificate: [UInt8]?
        ) throws -> HTTPClient {
            var configuration = HTTPClientConfiguration()
            configuration.tlsStack = stack
            configuration.connectTimeout = .seconds(5)
            configuration.trustAnchors = try certificate.map { try TLSTrustAnchors(rootsDER: [$0]) }
            return HTTPClient(configuration: configuration)
        }

        @Test(
            "both stacks reach a server whose certificate they pin, by name and by IP literal",
            arguments: [HTTPClientTLSStack.platform, .portable])
        func pinnedServerIsReached(stack: HTTPClientTLSStack) async throws {
            try await Self.withServer { port, certificate in
                let client = try Self.client(stack: stack, pinning: certificate)
                for host in ["localhost", "127.0.0.1"] {
                    let response = try await client.get("https://\(host):\(port)/")
                    #expect(response.status == .ok && response.body == Array("secure".utf8))
                    #expect(response.httpVersion == .http2 && response.tlsVersion == .tls13)
                }
                let request = HTTPRequest(
                    method: .get,
                    scheme: "https",
                    authority: "localhost:\(port)",
                    path: "/"
                )
                let streamed = try await client.withResponse(request) { response in
                    _ = try await response.collect()
                    return (response.httpVersion, response.tlsVersion)
                }
                #expect(streamed.0 == .http2 && streamed.1 == .tls13)
                await client.shutdown()
            }
        }

        @Test(
            "both stacks refuse a self-signed server they do not pin",
            arguments: [HTTPClientTLSStack.platform, .portable])
        func unpinnedServerIsRefused(stack: HTTPClientTLSStack) async throws {
            try await Self.withServer { port, _ in
                let client = try Self.client(stack: stack, pinning: nil)
                await #expect {
                    _ = try await client.get("https://localhost:\(port)/")
                } throws: { error in
                    guard case HTTPClientError.tlsFailed = error else {
                        return false
                    }
                    return true
                }
                await client.shutdown()
            }
        }

        @Test("only the platform stack reaches a TLS 1.2-only server")
        func tls12OnlyServer() async throws {
            try await Self.withServer(maxVersion: .tlsV12) { port, certificate in
                let platform = try Self.client(stack: .platform, pinning: certificate)
                let reached = try await platform.get("https://localhost:\(port)/")
                #expect(reached.status == .ok && reached.tlsVersion == .tls12)
                await platform.shutdown()

                let portable = try Self.client(stack: .portable, pinning: certificate)
                await #expect(throws: HTTPClientError.self) {
                    _ = try await portable.get("https://localhost:\(port)/")
                }
                await portable.shutdown()
            }
        }

        @Test("the platform stack never dials an address the filter refuses")
        func addressFilterHolds() async throws {
            try await Self.withServer { port, certificate in
                var configuration = HTTPClientConfiguration()
                configuration.tlsStack = .platform
                configuration.trustAnchors = try TLSTrustAnchors(rootsDER: [certificate])
                configuration.connectAddressFilter = {
                    !IPPrefixSet.nonGloballyRoutable.contains($0)
                }
                let client = HTTPClient(configuration: configuration)
                await #expect {
                    _ = try await client.get("https://localhost:\(port)/")
                } throws: { error in
                    guard case HTTPClientError.connectFailed(let reason) = error else {
                        return false
                    }
                    return reason.contains("refused by policy")
                }
                await client.shutdown()
            }
        }
    }

#endif
