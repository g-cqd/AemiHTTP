import HTTPTestSupport
import Synchronization
import Testing

@testable import HTTPClient
@testable import HTTPQUIC
@testable import HTTPTLS

/// The portable QUIC client offers the hybrid post-quantum group first.
///
/// Its key share alone is 1,216 bytes, so the ClientHello spans several Initial packets, each in a datagram of at least
/// 1,200 bytes (RFC 9000 §14.1).
@Suite("The portable QUIC client handshakes post-quantum")
struct PortableQUICPostQuantumTests {
    /// Whether `datagram` starts with an Initial: long header, fixed bit, type 0.
    ///
    /// Header protection masks only the low four bits of the first byte (RFC 9001 §5.4.1).
    private static func isInitial(_ datagram: [UInt8]) -> Bool {
        datagram.first.map { $0 & 0xF0 == 0xC0 } ?? false
    }

    @Test(
        "X25519MLKEM768 is negotiated, the ClientHello spanning full-size Initial datagrams",
        .enabled(if: TLSNamedGroup.isMLKEMAvailable, "ML-KEM needs macOS 26 or swift-crypto")
    )
    func hybridHandshake() async throws {
        let server = try await PortableQUICLoopback.start()
        defer { Task { await server.shutdown() } }
        let initialSizes = Mutex<[Int]>([])
        let relay = try LossyUDPRelay(upstreamPort: server.transport.boundPort) {
            way, _, datagram in
            if way == .toServer, Self.isInitial(datagram) {
                initialSizes.withLock { $0.append(datagram.count) }
            }
            return false
        }
        defer { relay.stop() }
        let connection = try await server.connect(via: relay.port)
        let group = connection.core.withLock(\.tls.selectedGroup)
        #expect(group == .x25519MLKEM768)
        let sizes = initialSizes.withLock(\.self)
        #expect(sizes.count >= 2, "the ClientHello fit one Initial: \(sizes)")
        #expect(sizes.allSatisfy { $0 >= 1_200 }, "a client Initial datagram was short: \(sizes)")
        await connection.close(errorCode: 0)
    }
}
