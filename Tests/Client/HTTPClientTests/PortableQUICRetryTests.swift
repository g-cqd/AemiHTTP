import HTTPTestSupport
import Synchronization
import Testing

@testable import HTTPClient
@testable import HTTPQUIC

/// RFC 9000 §8.1.2 end to end: a server that validates addresses answers a new client's Initial
/// with a Retry; the client echoes the token, and the handshake completes with the connection IDs
/// both ends check (§7.3).
@Suite("A portable QUIC server validates client addresses with Retry")
struct PortableQUICRetryTests {
    @Test("With validation always on, the handshake completes through a Retry")
    func handshakeThroughRetry() async throws {
        let server = try await PortableQUICLoopback.start(addressValidation: .always)
        defer { Task { await server.shutdown() } }
        let connection = try await server.connect()
        let (retried, retrySCID) = connection.core.withLock {
            ($0.handledRetry, $0.acceptedRetrySourceConnectionID)
        }
        #expect(retried, "the client never received a Retry")
        #expect(retrySCID?.count == 8)
        #expect(server.transport.activeSessionCount == 1)
        await connection.close(errorCode: 0)
    }

    @Test("Above the session threshold, only new clients are retried")
    func retryAboveThreshold() async throws {
        let server = try await PortableQUICLoopback.start(addressValidation: .aboveSessions(0))
        defer { Task { await server.shutdown() } }
        let first = try await server.connect()
        let second = try await server.connect()
        let firstRetried = first.core.withLock(\.handledRetry)
        let secondRetried = second.core.withLock(\.handledRetry)
        #expect(!firstRetried, "the first client was retried below the threshold")
        #expect(secondRetried, "the second client was not retried above it")
        await first.close(errorCode: 0)
        await second.close(errorCode: 0)
    }
}
