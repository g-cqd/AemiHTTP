import AemiProcess
import AemiRuntime
import Foundation
import HTTPCore
import HTTPServer
import HTTPTransport
import Synchronization
import Testing

@testable import HTTPClient
@testable import HTTPProxy

@Suite("Audit Hardening Regressions — Proxy, Pool, Health, Codable & Admin")
struct AuditHardeningRegressionTests {
    @Test("ServiceStack.ProcessSpec round-trips maxRestarts and restartWindowSeconds through JSON")
    func processSpecCodableRoundTripsRestartIntensity() throws {
        let spec = ServiceStack.ProcessSpec(
            name: "api",
            executable: "/usr/bin/env",
            arguments: ["true"],
            maxRestarts: 7,
            restartWindowSeconds: 45.5
        )
        let encoded = try JSONEncoder().encode(spec)
        let decoded = try JSONDecoder().decode(ServiceStack.ProcessSpec.self, from: encoded)
        #expect(decoded.maxRestarts == 7)
        #expect(decoded.restartWindowSeconds == 45.5)
        #expect(decoded == spec)
    }

    @Test("ReverseProxyResponder releases upstream lease exactly once on connect failure")
    func reverseProxySingleReleaseOnFailure() async {
        #if canImport(Darwin)
            let backbone = TransportBackbone.posixKqueue
        #else
            let backbone = TransportBackbone.posixEpoll
        #endif
        let probe = try? TransportFactory.make(
            TransportConfiguration(host: "127.0.0.1", port: 0, backbone: backbone)
        )
        var unusedPort: UInt16 = 1
        if let probe {
            let stream = try? await probe.start(admission: nil)
            unusedPort = probe.boundPort
            await probe.shutdown()
            _ = stream
        }

        // Failure threshold = 2: one failed request MUST NOT eject the upstream (would fail on double-release).
        let proxy = ReverseProxyResponder(
            upstreams: [ProxyUpstream(host: "127.0.0.1", port: unusedPort)],
            outlierFailureThreshold: 2,
            outlierEjectionDuration: .seconds(60)
        )
        let res = await proxy.respond(
            to: HTTPRequest(method: .get, path: "/fail"),
            body: .collected([]),
            context: RequestContext()
        )
        #expect(res.head.status == .badGateway)
        let snap = proxy.upstreamSnapshots()
        #expect(snap.count == 1)
        #expect(snap[0].inflight == 0)
        #expect(snap[0].ejected == false)
    }

    @Test("AdminControlPlane.sendRequest rejects CRLF/control characters in method and path")
    func adminSendRequestRejectsCRLFInjection() {
        #expect(throws: TransportError.self) {
            _ = try AdminControlPlane.sendRequest(
                socketPath: "/tmp/nonexistent-admin-test.sock",
                method: "GET",
                path: "/admin/v1/status HTTP/1.1\r\nX-Injected: 1"
            )
        }
        #expect(throws: TransportError.self) {
            _ = try AdminControlPlane.sendRequest(
                socketPath: "/tmp/nonexistent-admin-test.sock",
                method: "GET\r\n",
                path: "/admin/v1/status"
            )
        }
    }

    @Test("PhiAccrualDetector reports hasBaseline accurately before and after two heartbeats")
    func phiDetectorBaseline() {
        var det = PhiAccrualDetector(threshold: 8.0)
        #expect(!det.hasBaseline)
        det.heartbeat(at: 1_000_000_000)
        #expect(!det.hasBaseline)
        det.heartbeat(at: 2_000_000_000)
        #expect(det.hasBaseline)
        #expect(det.isAvailable(at: 2_500_000_000))
    }

    @Test("HTTPConnectionPool.shutdown resumes suspended H3 dial waiters cleanly without hanging")
    func h3DialWaiterUnblocksOnShutdown() async throws {
        struct HangingDialer: QUICClientDialer {
            let started: AsyncStream<Void>.Continuation

            func connect(
                host _: String, port _: UInt16, alpnProtocols _: [String]
            ) async throws -> any QUICConnection {
                started.yield(())
                try await Task.sleep(for: .seconds(30))
                throw TransportError.closed
            }
        }
        let (dialStarted, dialStartedCont) = AsyncStream<Void>.makeStream()
        var config = HTTPClientConfiguration()
        config.preferredProtocols = [.http3]
        config.quicDialer = HangingDialer(started: dialStartedCont)
        let pool = HTTPConnectionPool(configuration: config)
        let origin = try HTTPOrigin(scheme: "https", authority: "h3-shutdown.example:443")

        let firstDial = Task { try? await pool.acquire(origin) }
        var iter = dialStarted.makeAsyncIterator()
        _ = await iter.next()

        let waiterTask = Task { () -> Bool in
            do {
                _ = try await pool.acquire(origin)
                return false
            }
            catch let err as HTTPClientError where err == .connectionClosed {
                return true
            }
            catch {
                return true
            }
        }
        try await Task.sleep(for: .milliseconds(20))
        await pool.shutdown()
        firstDial.cancel()
        let unblocked = await waiterTask.value
        #expect(unblocked)
    }

    @Test("HTTPConnectionPool cancels queued H3 dial waiter immediately on task cancellation")
    func h3DialWaiterCancelsPromptly() async throws {
        struct HangingDialer: QUICClientDialer {
            let started: AsyncStream<Void>.Continuation

            func connect(
                host _: String, port _: UInt16, alpnProtocols _: [String]
            ) async throws -> any QUICConnection {
                started.yield(())
                try await Task.sleep(for: .seconds(30))
                throw TransportError.closed
            }
        }
        let (dialStarted, dialStartedCont) = AsyncStream<Void>.makeStream()
        var config = HTTPClientConfiguration()
        config.preferredProtocols = [.http3]
        config.quicDialer = HangingDialer(started: dialStartedCont)
        let pool = HTTPConnectionPool(configuration: config)
        let origin = try HTTPOrigin(scheme: "https", authority: "h3-cancel.example:443")

        let firstDial = Task { try? await pool.acquire(origin) }
        var iter = dialStarted.makeAsyncIterator()
        _ = await iter.next()

        let waiterTask = Task { try await pool.acquire(origin) }
        try await Task.sleep(for: .milliseconds(20))
        let start = ContinuousClock.now
        waiterTask.cancel()
        do {
            _ = try await waiterTask.value
            Issue.record("expected cancellation")
        }
        catch is CancellationError {
            #expect(ContinuousClock.now - start < .seconds(2))
        }
        firstDial.cancel()
        await pool.shutdown()
    }

    @Test("Route.query handles HTTP QUERY method with request body end-to-end via HTTPClient")
    func queryMethodEndToEnd() async throws {
        #if canImport(Darwin)
            let backbone = TransportBackbone.posixKqueue
        #else
            let backbone = TransportBackbone.posixEpoll
        #endif
        let transport = try TransportFactory.make(
            TransportConfiguration(host: "127.0.0.1", port: 0, backbone: backbone)
        )
        let router = Router {
            Route.query("/search") { _, body, _ in
                let bytes = await body.collect()
                return ServerResponse(HTTPResponse(status: .ok), body: bytes)
            }
        }
        let server = HTTPServer(transport: transport, responder: router)
        let serverTask = Task { try? await server.run() }
        var port: UInt16 = 0
        for _ in 0 ..< 400 where port == 0 {
            port = transport.boundPort
            if port == 0 { try await Task.sleep(for: .milliseconds(5)) }
        }
        try #require(port != 0)
        defer {
            Task {
                await server.shutdown(within: .milliseconds(100))
                serverTask.cancel()
            }
        }

        let client = HTTPClient()
        defer { Task { await client.shutdown() } }
        let payload = Array(#"{"filter":"active"}"#.utf8)
        let req = HTTPRequest(
            method: .query,
            scheme: "http",
            authority: "127.0.0.1:\(port)",
            path: "/search"
        )
        let res = try await client.execute(req, body: payload)
        #expect(res.status == .ok)
        #expect(res.body == payload)
    }
}
