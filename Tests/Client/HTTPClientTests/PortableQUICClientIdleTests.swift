import HTTPTLS
// swift-format sorts case-sensitively, SwiftLint does not; they disagree on this pair.
// swiftlint:disable:next sorted_imports
import HTTPTestSupport
import HTTPTransport
import Synchronization
import Testing

@testable import HTTPClient
@testable import HTTPQUIC

/// RFC 9000 §10.1 on the portable client: a connection nothing arrives on for the idle timeout both
/// ends agreed to is discarded, so a client never keeps a connection its server already dropped.
@Suite("The portable QUIC client discards an idle connection")
struct PortableQUICClientIdleTests {
    /// How long each end took to discard the connection; `nil` if it was still open after the budget.
    struct Discarded {
        var client: Duration?
        var server: Duration?
    }

    /// Polls `isClosed` until it holds or the liveness budget runs out.
    private static func time(
        since start: ContinuousClock.Instant,
        until isClosed: () -> Bool
    ) async throws -> Duration? {
        let deadline = start + TestLivenessBudget.scaled(.seconds(10))
        while !isClosed() {
            guard ContinuousClock.now < deadline else {
                return nil
            }
            try await Task.sleep(for: .milliseconds(10))
        }
        return ContinuousClock.now - start
    }

    /// Connects a client with `clientIdle` to a server with `serverIdle`, then times each end
    /// discarding the idle connection.
    private static func timeUntilDiscarded(
        clientIdle: Duration,
        serverIdle: Duration
    ) async throws -> Discarded {
        let (identity, certDER) = try PortableQUICEndToEndTests.makeSelfSignedIdentity()
        let server = PortableQUICServerTransport(
            host: "127.0.0.1",
            port: 0,
            identity: identity,
            alpnProtocols: ["h3"],
            idleTimeout: serverIdle
        )
        let accepted = try await server.start(admission: nil)
        defer { Task { await server.shutdown() } }
        let connection = PortableQUICClientConnection(
            host: "127.0.0.1",
            port: server.boundPort,
            fd: try PortableQUICClientConnection.openConnectedUDPSocket(
                host: "127.0.0.1",
                port: server.boundPort
            ),
            alpnProtocols: ["h3"],
            anchors: try TLSTrustAnchors(rootsDER: [certDER]),
            idleTimeout: clientIdle
        )
        try await connection.performHandshake(timeout: .seconds(10))
        let start = ContinuousClock.now
        var serverSide = accepted.makeAsyncIterator()
        let serverConnection = try #require(
            await serverSide.next() as? PortableQUICServerConnection)
        async let clientEnd = time(since: start) { connection.core.withLock(\.closed) }
        async let serverEnd = time(since: start) { serverConnection.core.withLock(\.closed) }
        let discarded = try await Discarded(client: clientEnd, server: serverEnd)
        await connection.close(errorCode: 0)
        return discarded
    }

    /// Checks that both ends discarded the connection, neither before `timeout` nor near the longer
    /// timeout or the server's 10-second handshake deadline, which the shorter one must preempt.
    private static func expectBothDiscarded(_ discarded: Discarded, after timeout: Duration) {
        for (end, elapsed) in [("client", discarded.client), ("server", discarded.server)] {
            #expect(elapsed != nil, "the \(end) never discarded the idle connection")
            if let elapsed {
                #expect(elapsed >= timeout - .milliseconds(50), "the \(end) discarded early")
                #expect(elapsed < .seconds(5), "the \(end) kept the longer idle timeout")
            }
        }
    }

    @Test("The client's shorter idle timeout applies to both ends")
    func clientTimeoutWins() async throws {
        let discarded = try await Self.timeUntilDiscarded(
            clientIdle: .milliseconds(300),
            serverIdle: .seconds(30)
        )
        Self.expectBothDiscarded(discarded, after: .milliseconds(300))
    }

    @Test("The server's shorter idle timeout applies to both ends")
    func serverTimeoutWins() async throws {
        let discarded = try await Self.timeUntilDiscarded(
            clientIdle: .seconds(30),
            serverIdle: .milliseconds(300)
        )
        Self.expectBothDiscarded(discarded, after: .milliseconds(300))
    }
}
