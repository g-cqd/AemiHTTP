//
//  HTTPClientHTTP3SafetyTests.swift
//  HTTPClientTests
//
//  What HTTP/3 may not bypass (found 2026-12-07 comparing the client with URLSession):
//
//  - An Alt-Svc alternative naming another host was dialed, and its certificate checked against
//    that host: whoever sets a response header chose the server, against RFC 7838 §2.1. Only
//    alternatives on the origin's own host are used now.
//  - The address filter guarded TCP only: Apple's QUIC dialer resolves for itself, so with a
//    filter set the client must not use a dialer that cannot enforce it.
//  - Apple's QUIC dialer trusted the system roots whatever `trustAnchors` said, and a refused
//    certificate surfaced as `timedOut`.
//

internal import HTTPCore
internal import HTTPServer
internal import HTTPTestSupport
internal import HTTPTransport
internal import Synchronization
import Testing

@testable internal import HTTPClient

#if canImport(Network)
    internal import HTTPTLS
#endif

@Suite("HTTPClient — what HTTP/3 may not bypass", .realNetwork)
struct HTTPClientHTTP3SafetyTests {
    @Test("an Alt-Svc alternative on another host is ignored; one on the origin's host is kept")
    func crossHostAlternativeIgnored() throws {
        var cache = AltSvcCache()
        let origin = try HTTPOrigin(scheme: "https", authority: "example.com:443")
        let now = ContinuousClock.now
        cache.observe(headerValue: #"h3="elsewhere.example:443""#, for: origin, now: now)
        #expect(cache.endpoint(for: origin, now: now) == nil)
        cache.observe(headerValue: #"h3="example.com:8443""#, for: origin, now: now)
        #expect(cache.endpoint(for: origin, now: now)?.port == 8_443)
        cache.observe(headerValue: #"h3="EXAMPLE.com:9443""#, for: origin, now: now)
        let caseless = cache.endpoint(for: origin, now: now)?.port
        #expect(caseless == 9_443, "host names compare caselessly")
    }

    /// A QUIC dialer that counts its dials and fails them, and cannot enforce an address filter.
    private final class CountingQUICDialer: QUICClientDialer, Sendable {
        let dials = Mutex(0)

        deinit {
            // No teardown beyond ARC.
        }

        func connect(
            host _: String,
            port _: UInt16,
            alpnProtocols _: [String]
        ) async throws -> any QUICConnection {
            dials.withLock { $0 += 1 }
            throw TransportError.ioFailed("refused")
        }
    }

    @Test("with an address filter, a QUIC dialer that cannot enforce it is never used")
    func addressFilterKeepsUnenforcingDialerOut() async throws {
        let dialer = CountingQUICDialer()
        var configuration = HTTPClientConfiguration()
        configuration.preferredProtocols = [.http3]
        configuration.quicDialer = dialer
        configuration.connectAddressFilter = { _ in true }
        let client = HTTPClient(configuration: configuration)
        await #expect {
            _ = try await client.get("https://localhost:9/")
        } throws: { error in
            guard case HTTPClientError.connectFailed(let reason) = error else {
                return false
            }
            return reason.contains("address filter")
        }
        #expect(dialer.dials.withLock(\.self) == 0)
        await client.shutdown()
    }

    #if canImport(Network)
        /// An HTTP/3 server on `127.0.0.1` with the dev identity; `body` gets its port and certificate.
        private static func withHTTP3Server(
            _ body: @Sendable (UInt16, [UInt8]) async throws -> Void
        ) async throws {
            let (tls, certificate) = try DevTLSIdentity.selfSignedWithCertificate(
                applicationProtocols: ["h3"]
            )
            let transport = LegacyQUICTransport(
                configuration: TransportConfiguration(
                    host: "127.0.0.1",
                    port: 0,
                    backbone: .networkFramework,
                    tls: tls
                )
            )
            let server = HTTPServer(
                transport: try TransportFactory.make(
                    TransportConfiguration(port: 0, backbone: .fake)
                ),
                responder: ClosureResponder { _, _, _ in
                    ServerResponse(HTTPResponse(status: .ok), body: Array("h3".utf8))
                },
                quicTransport: transport
            )
            let runTask = Task { try? await server.run() }
            var port: UInt16 = 0
            for _ in 0 ..< TestLivenessBudget.pollCount where port == 0 {
                port = transport.boundPort
                if port == 0 { try await Task.sleep(for: TestLivenessBudget.pollInterval) }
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

        private static func http3Client(pinning certificate: [UInt8]?) throws -> HTTPClient {
            var configuration = HTTPClientConfiguration()
            configuration.preferredProtocols = [.http3]
            configuration.connectTimeout = .seconds(10)
            configuration.trustAnchors = try certificate.map { try TLSTrustAnchors(rootsDER: [$0]) }
            configuration.quicDialer = NetworkQUICClientDialer(
                pinnedRootsDER: certificate.map { [$0] }
            )
            return HTTPClient(configuration: configuration)
        }

        @Test("default HTTP/3 dialer is PortableQUICClientDialer and enforces connectAddressFilter")
        func defaultDialerIsPortableAndEnforcesAddressFilter() async throws {
            var configuration = HTTPClientConfiguration()
            configuration.preferredProtocols = [.http3]
            configuration.connectAddressFilter = { _ in false }
            let client = HTTPClient(configuration: configuration)
            await #expect {
                _ = try await client.get("https://127.0.0.1:9/")
            } throws: { error in
                guard case HTTPClientError.connectFailed = error else {
                    return false
                }
                return true
            }
            await client.shutdown()
        }

        @Test(
            "Apple's QUIC dialer trusts the pinned anchors, and refuses the server without them",
            .timeLimit(TestLivenessBudget.timeLimit(minutes: 1)))
        func http3HonorsTrustAnchors() async throws {
            guard #available(macOS 26, iOS 26, *) else {
                return
            }
            try await Self.withHTTP3Server { port, certificate in
                let pinned = try Self.http3Client(pinning: certificate)
                let response = try await pinned.get("https://127.0.0.1:\(port)/")
                #expect(response.status == .ok && response.httpVersion == .http3)
                await pinned.shutdown()

                let unpinned = try Self.http3Client(pinning: nil)
                let clock = ContinuousClock()
                let start = clock.now
                await #expect {
                    _ = try await unpinned.get("https://127.0.0.1:\(port)/")
                } throws: { error in
                    guard case HTTPClientError.tlsFailed = error else {
                        return false
                    }
                    return true
                }
                #expect(clock.now - start < .seconds(5), "a refused certificate is not a timeout")
                await unpinned.shutdown()
            }
        }
    #endif
}
