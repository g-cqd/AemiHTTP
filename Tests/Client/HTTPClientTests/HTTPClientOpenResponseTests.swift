//
//  HTTPClientOpenResponseTests.swift
//  HTTPClientTests
//
//  Tests for the non-scoped streaming API (`HTTPClient.openResponse(_:body:)`, t20):
//  - `for try await chunk in response.body` streams over HTTP/1.1 and HTTP/2.
//  - Draining to EOF returns a clean HTTP/1.1 keep-alive connection to the pool (`maxConnectionsPerHost = 1`).
//  - Explicit `cancel()` mid-stream releases the HTTP/1.1 pool slot immediately.
//  - Dropping an unread response (`deinit`) releases the HTTP/1.1 pool slot automatically.
//  - `collect(maxBytes:)` enforces the byte limit and releases the connection on overflow.
//

import HTTPClient
import HTTPCore
import HTTPServer
import HTTPTLS
// swift-format sorts case-sensitively, SwiftLint does not; they disagree on this pair.
// swiftlint:disable:next sorted_imports
import HTTPTestSupport
import HTTPTransport
import Testing

@Suite("HTTPClient — non-scoped streaming openResponse", .realNetwork, .serialized)
struct HTTPClientOpenResponseTests {
    private static func getRequest(
        scheme: String = "http",
        host: String = "127.0.0.1",
        port: UInt16,
        path: String
    ) -> HTTPRequest {
        HTTPRequest(method: .get, scheme: scheme, authority: "\(host):\(port)", path: path)
    }

    /// Starts a cleartext HTTP/1.1 server serving a 128 KiB payload at `/big` and `"ok"` elsewhere.
    private static func withHTTP1Server(
        _ body: @Sendable (UInt16) async throws -> Void
    ) async throws {
        let big = [UInt8](repeating: 0x41, count: 128 * 1_024)
        #if canImport(Darwin)
            let backbone: TransportBackbone = .posixKqueue
        #else
            let backbone: TransportBackbone = .posixEpoll
        #endif
        let transport = try TransportFactory.make(
            TransportConfiguration(host: "127.0.0.1", port: 0, backbone: backbone)
        )
        let server = HTTPServer(
            transport: transport,
            responder: ClosureResponder { request, _, _ in
                if request.path == "/big" {
                    return ServerResponse(HTTPResponse(status: .ok), body: big)
                }
                return ServerResponse(HTTPResponse(status: .ok), body: Array("ok".utf8))
            }
        )
        let task = Task { try? await server.run() }
        var port: UInt16 = 0
        for _ in 0 ..< 200 {
            port = transport.boundPort
            if port != 0 {
                break
            }
            try await Task.sleep(for: .milliseconds(10))
        }
        try #require(port != 0)
        do {
            try await body(port)
        }
        catch {
            await server.shutdown(within: .milliseconds(200))
            task.cancel()
            throw error
        }
        await server.shutdown(within: .milliseconds(200))
        task.cancel()
    }

    @Test("for-try-await drains HTTP/1.1 body and returns connection to a 1-slot pool")
    func drainReturnsConnectionToPool() async throws {
        try await Self.withHTTP1Server { port in
            var config = HTTPClientConfiguration()
            config.maxConnectionsPerHost = 1
            config.requestTimeout = .seconds(5)
            let client = HTTPClient(configuration: config)

            let request = Self.getRequest(port: port, path: "/big")
            let response = try await client.openResponse(request)
            #expect(response.status == .ok)
            #expect(response.httpVersion == .http1_1)

            var total = 0
            for try await chunk in response.body {
                total += chunk.count
            }
            #expect(total == 128 * 1_024)

            // The single pool slot must now be free for a follow-up request.
            let second = try await client.get("http://127.0.0.1:\(port)/")
            #expect(second.status == .ok)
            #expect(second.body == Array("ok".utf8))
            await client.shutdown()
        }
    }

    @Test("cancel() mid-stream releases a 1-slot HTTP/1.1 pool immediately")
    func cancelReleasesPoolSlot() async throws {
        try await Self.withHTTP1Server { port in
            var config = HTTPClientConfiguration()
            config.maxConnectionsPerHost = 1
            config.requestTimeout = .seconds(5)
            let client = HTTPClient(configuration: config)

            let request = Self.getRequest(port: port, path: "/big")
            let response = try await client.openResponse(request)
            #expect(response.status == .ok)
            await response.cancel()
            // Subsequent next() after cancel returns nil without hanging.
            #expect(try await response.next() == nil)

            let followUp = try await client.get("http://127.0.0.1:\(port)/")
            #expect(followUp.status == .ok)
            await client.shutdown()
        }
    }

    @Test("dropping an unread openResponse releases its 1-slot HTTP/1.1 pool in deinit")
    func deinitReleasesPoolSlot() async throws {
        try await Self.withHTTP1Server { port in
            var config = HTTPClientConfiguration()
            config.maxConnectionsPerHost = 1
            config.requestTimeout = .seconds(5)
            let client = HTTPClient(configuration: config)

            do {
                let request = Self.getRequest(port: port, path: "/big")
                let response = try await client.openResponse(request)
                #expect(response.status == .ok)
                // Dropped unread at end of scope — deinit must release the pool slot.
            }

            let followUp = try await client.get("http://127.0.0.1:\(port)/")
            #expect(followUp.status == .ok)
            #expect(followUp.body == Array("ok".utf8))
            await client.shutdown()
        }
    }

    @Test("collect(maxBytes:) rejects oversized bodies and releases the connection")
    func collectEnforcesLimitAndReleases() async throws {
        try await Self.withHTTP1Server { port in
            var config = HTTPClientConfiguration()
            config.maxConnectionsPerHost = 1
            config.requestTimeout = .seconds(5)
            let client = HTTPClient(configuration: config)

            let request = Self.getRequest(port: port, path: "/big")
            let response = try await client.openResponse(request)
            await #expect(throws: HTTPClientError.responseTooLarge(limit: 1_024)) {
                _ = try await response.collect(maxBytes: 1_024)
            }

            let followUp = try await client.get("http://127.0.0.1:\(port)/")
            #expect(followUp.status == .ok)
            await client.shutdown()
        }
    }

    #if canImport(Network) && canImport(Security)
        @Test("openResponse streams over HTTP/2 and cancels cleanly when stopped early")
        func streamsOverHTTP2() async throws {
            try await HTTPSTestServer.withServer { port, certDER in
                var config = HTTPClientConfiguration()
                config.tlsStack = .portable
                config.trustAnchors = try TLSTrustAnchors(rootsDER: [certDER])
                let client = HTTPClient(configuration: config)

                let request = Self.getRequest(
                    scheme: "https",
                    host: "localhost",
                    port: port,
                    path: "/"
                )
                let response = try await client.openResponse(request)
                #expect(response.status == .ok)
                #expect(response.httpVersion == .http2)
                let bytes = try await response.collect()
                #expect(!bytes.isEmpty)

                // Open a second stream and cancel it early; a third request on the same h2 driver works.
                let cancelled = try await client.openResponse(request)
                await cancelled.cancel()
                let third = try await client.get("https://localhost:\(port)/")
                #expect(third.status == .ok)
                await client.shutdown()
            }
        }
    #endif
}
