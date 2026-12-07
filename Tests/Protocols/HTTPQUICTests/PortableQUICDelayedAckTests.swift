import HTTPQUIC
import HTTPTestSupport
import Synchronization
import Testing

/// RFC 9000 §13.2 on the portable server: an ACK for a lone in-order packet waits (up to
/// max_ack_delay) so it can ride on the response, instead of costing a datagram of its own.
@Suite("Portable QUIC server delays ACKs it can piggyback")
struct PortableQUICDelayedAckTests {
    @Test("A lone in-order packet is not acknowledged at once")
    func lonePacketWaits() async throws {
        let server = OneRTTServer.make()
        try await server.receivePing(0)
        #expect(server.sent.list.withLock(\.count) == 0)
    }

    @Test("Every second ack-eliciting packet is acknowledged at once, both in one ACK")
    func secondPacketAcknowledges() async throws {
        let server = OneRTTServer.make()
        try await server.receivePing(0)
        try await server.receivePing(1)
        #expect(server.sent.list.withLock(\.count) == 1)
        guard case .ack(let largest, _, let firstRange, _) = try server.lastAck() else {
            Issue.record("expected an ACK")
            return
        }
        #expect(largest == 1)
        #expect(firstRange == 1)
    }

    @Test("The delayed ACK still goes out within max_ack_delay, reporting its delay")
    func delayedAckIsSent() async throws {
        let server = OneRTTServer.make()
        try await server.receivePing(0)
        for _ in 0 ..< TestLivenessBudget.pollCount where server.sent.list.withLock(\.isEmpty) {
            try await Task.sleep(for: TestLivenessBudget.pollInterval)
        }
        guard case .ack(let largest, let delay, _, _) = try server.lastAck() else {
            Issue.record("expected a delayed ACK")
            return
        }
        #expect(largest == 0)
        #expect(delay > 0)
    }
}
