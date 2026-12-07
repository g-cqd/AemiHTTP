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
            advertisingHTTP3: Bool = false,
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
                responder: ClosureResponder { request, _, _ in
                    if request.path == "/stall" {
                        // One chunk, then silence: a stream whose server stopped sending.
                        return ServerResponse(
                            HTTPResponse(status: .ok),
                            stream: ResponseStream { writer in
                                try await writer.write(Array("first".utf8))
                                try? await Task.sleep(for: .seconds(30))
                            }
                        )
                    }
                    var head = HTTPResponse(status: .ok)
                    if advertisingHTTP3, let altSvc = HTTPFieldName("alt-svc") {
                        _ = head.headerFields.append("h3=\":9\"; ma=60", for: altSvc)
                    }
                    return ServerResponse(head, body: Array("secure".utf8))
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

        @Test(
            "a streamed response that goes silent fails after the idle timeout, on both protocols",
            .timeLimit(TestLivenessBudget.timeLimit(minutes: 1)),
            arguments: [HTTPClientProtocol.http2, .http1_1])
        func silentStreamTimesOut(protocol wire: HTTPClientProtocol) async throws {
            try await Self.withServer { port, certificate in
                var configuration = HTTPClientConfiguration()
                configuration.trustAnchors = try TLSTrustAnchors(rootsDER: [certificate])
                configuration.preferredProtocols = [wire]
                configuration.streamIdleTimeout = .milliseconds(300)
                let client = HTTPClient(configuration: configuration)
                let request = HTTPRequest(
                    method: .get,
                    scheme: "https",
                    authority: "localhost:\(port)",
                    path: "/stall"
                )
                let clock = ContinuousClock()
                let start = clock.now
                await #expect(throws: HTTPClientError.timedOut) {
                    try await client.withResponse(request) { response in
                        #expect(response.httpVersion == wire)
                        #expect(try await response.next() == Array("first".utf8))
                        _ = try await response.next()
                    }
                }
                #expect(clock.now - start < .seconds(5), "it waited \(clock.now - start)")
                await client.shutdown()
            }
        }

        /// A QUIC dialer whose handshake never answers, like a network that drops UDP.
        private struct UnansweredQUICDialer: QUICClientDialer {
            let cancelled: AsyncEventProbe<Bool>

            func connect(
                host _: String,
                port _: UInt16,
                alpnProtocols _: [String]
            ) async throws -> any QUICConnection {
                await withTaskCancellationHandler {
                    try? await Task.sleep(for: .seconds(3_600))
                } onCancel: {
                    cancelled.record(true)
                }
                throw CancellationError()
            }
        }

        @Test(
            "an HTTP/3 dial that never answers costs no request: TCP carries it within the delay",
            .timeLimit(TestLivenessBudget.timeLimit(minutes: 1)))
        func unansweredHTTP3FallsBackToTCP() async throws {
            try await Self.withServer(advertisingHTTP3: true) { port, certificate in
                let cancelled = AsyncEventProbe<Bool>()
                var configuration = HTTPClientConfiguration()
                configuration.trustAnchors = try TLSTrustAnchors(rootsDER: [certificate])
                configuration.preferredProtocols = [.http3, .http2, .http1_1]
                configuration.quicDialer = UnansweredQUICDialer(cancelled: cancelled)
                configuration.connectTimeout = .seconds(5)
                let client = HTTPClient(configuration: configuration)
                let url = "https://localhost:\(port)/"
                let learning = try await client.get(url)
                #expect(learning.httpVersion == .http2, "the first request learns Alt-Svc")

                let clock = ContinuousClock()
                for attempt in 0 ..< 2 {
                    // The first dials QUIC and gives up waiting after the delay; the second finds
                    // that dial still in flight and does not wait for it at all.
                    let start = clock.now
                    let response = try await client.get(url)
                    let elapsed = clock.now - start
                    #expect(response.status == .ok && response.httpVersion == .http2)
                    #expect(elapsed < .seconds(2), "attempt \(attempt) took \(elapsed)")
                }
                await client.shutdown()
                _ = try await cancelled.wait(forAtLeast: 1, timeout: .seconds(10))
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
