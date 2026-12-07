import HTTPCore
import HTTPQUIC
import HTTPTLS
// swift-format sorts case-sensitively, SwiftLint does not; they disagree on this pair.
// swiftlint:disable:next sorted_imports
import HTTPTestSupport
import HTTPTransport
import Synchronization
import Testing

@testable import HTTPClient

/// RFC 9002 §6.2 on a real handshake: when a flight is lost on the way, the loss detection timers
/// on both ends recover it, instead of the handshake stalling.
@Suite("A QUIC handshake completes when a flight is lost")
struct PortableQUICHandshakeLossTests {
    /// The QUIC v1 long-header packet types a datagram can start with (RFC 9000 §17.2).
    enum LongHeader: UInt8 {
        case initial = 0
        case handshake = 2

        /// The type of a datagram's first packet, or `nil` for a short header.
        init?(firstByteOf datagram: [UInt8]) {
            guard let first = datagram.first, first & 0x80 != 0 else {
                return nil
            }
            self.init(rawValue: (first >> 4) & 0x03)
        }
    }

    /// Runs a handshake through a relay dropping `packet` datagrams of `direction`.
    ///
    /// The relay drops the first such datagram and every one sent within `burst` after it, and the
    /// result is how many it dropped once both ends completed the handshake.
    private static func handshake(
        droppingFirst packet: LongHeader?,
        _ direction: LossyUDPRelay.Direction,
        burst: Duration = .zero
    ) async throws -> Int {
        let (identity, certDER) = try PortableQUICEndToEndTests.makeSelfSignedIdentity()
        let server = PortableQUICServerTransport(
            host: "127.0.0.1",
            port: 0,
            identity: identity,
            alpnProtocols: ["h3"]
        )
        let accepted = try await server.start(admission: nil)
        let firstDrop = Mutex<ContinuousClock.Instant?>(nil)
        let relay = try LossyUDPRelay(upstreamPort: server.boundPort) { way, _, datagram in
            guard way == direction, let packet, LongHeader(firstByteOf: datagram) == packet else {
                return false
            }
            return firstDrop.withLock { first in
                guard let first else {
                    first = .now
                    return true
                }
                return ContinuousClock.now - first <= burst && burst > .zero
            }
        }
        defer {
            relay.stop()
            Task { await server.shutdown() }
        }
        let anchors = try TLSTrustAnchors(rootsDER: [certDER])
        let connection = try await PortableQUICClientDialer(trustAnchors: anchors)
            .connect(
                host: "127.0.0.1",
                port: relay.port,
                alpnProtocols: ["h3"]
            )
        // The server yields a connection only once its own side of the handshake completed; a
        // regression must fail within the liveness budget, not hang.
        let completed = await withTaskGroup(of: Bool.self) { group in
            group.addTask {
                var serverSide = accepted.makeAsyncIterator()
                return await serverSide.next() != nil
            }
            group.addTask {
                try? await Task.sleep(for: TestLivenessBudget.scaled(.seconds(10)))
                return false
            }
            let first = await group.next() ?? false
            group.cancelAll()
            return first
        }
        #expect(completed, "the server never completed its side of the handshake")
        await connection.close(errorCode: 0)
        return relay.droppedCount
    }

    @Test("Control: through the relay with nothing lost, the handshake completes")
    func noLoss() async throws {
        #expect(try await Self.handshake(droppingFirst: nil, .toClient) == 0)
    }

    @Test("Losing the server's Initial (ServerHello) is recovered")
    func lostServerInitial() async throws {
        #expect(try await Self.handshake(droppingFirst: .initial, .toClient) == 1)
    }

    @Test("Losing the first datagram of the server's Handshake flight is recovered")
    func lostServerHandshakeFlight() async throws {
        #expect(try await Self.handshake(droppingFirst: .handshake, .toClient) == 1)
    }

    @Test("Losing the client's first Initial (ClientHello) is recovered")
    func lostClientInitial() async throws {
        #expect(try await Self.handshake(droppingFirst: .initial, .toServer) == 1)
    }

    /// The client's first Handshake datagrams may be bare ACKs; dropping all of a short burst
    /// makes sure its Finished is among them.
    @Test("Losing the client's Handshake flight (Finished) is recovered")
    func lostClientFinished() async throws {
        let dropped = try await Self.handshake(
            droppingFirst: .handshake,
            .toServer,
            burst: .milliseconds(200)
        )
        #expect(dropped >= 1)
    }
}
