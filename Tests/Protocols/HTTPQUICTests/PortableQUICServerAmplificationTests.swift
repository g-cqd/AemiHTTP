import Crypto
import HTTPCore
import HTTPTLS
import HTTPTransport
import Synchronization
import Testing

@testable import HTTPQUIC

/// RFC 9000 §8.1 on the portable server: before the client's address is validated, the server sends
/// at most three times what it received, so a spoofed source address cannot use it as an amplifier.
@Suite("Portable QUIC server limits what it sends to an unvalidated address")
struct PortableQUICServerAmplificationTests {
    private static let clientCID = Array(repeating: UInt8(0x22), count: 8)

    private static func makeServer(_ sent: SentDatagrams) -> PortableQUICServerConnection {
        PortableQUICServerConnection(
            peer: TransportAddress(host: "127.0.0.1", port: 4_433),
            clientOriginalDCID: Array(repeating: 0x11, count: 8),
            peerConnectionID: clientCID,
            identitySelector: NoHandshake(),
            alpnProtocols: ["h3"]
        ) { datagram in
            sent.record(datagram)
        }
    }

    /// A 1,200-byte Initial-shaped datagram that does not authenticate: it still counts (§8.1).
    private static let junkInitial: [UInt8] = {
        var bytes: [UInt8] = [0xC3, 0, 0, 0, 1, 8] + Array(repeating: 0x11, count: 8) + [8]
        bytes += clientCID
        while bytes.count < 1_200 { bytes.append(UInt8(truncatingIfNeeded: bytes.count)) }
        return bytes
    }()

    @Test("Before validation, at most three times the received bytes leave; the rest waits")
    func sendingIsLimitedBeforeValidation() async throws {
        let sent = SentDatagrams()
        let server = Self.makeServer(sent)
        _ = try await server.handleDatagram(Self.junkInitial)
        for _ in 0 ..< 4 { try server.transmit(Array(repeating: 0xEE, count: 1_250)) }
        // 3 x 1,200 = 3,600 bytes: two 1,250-byte datagrams fit, the third would make 3,750.
        #expect(sent.list.withLock(\.count) == 2)
    }

    @Test("A Handshake packet from the client validates its address and releases what waited")
    func handshakePacketValidates() async throws {
        let sent = SentDatagrams()
        let server = Self.makeServer(sent)
        _ = try await server.handleDatagram(Self.junkInitial)
        for _ in 0 ..< 4 { try server.transmit(Array(repeating: 0xEE, count: 1_250)) }
        let clientHandshakeKeys = QUICPacketProtection(
            suite: .aes128GcmSha256,
            trafficSecret: SymmetricKey(size: .bits256)
        )
        let serverCID = server.core.withLock { st in
            st.handshakeReceive = clientHandshakeKeys
            return st.localConnectionID
        }
        let handshake = try QUICPacketCodec.encodeHandshake(
            dcid: serverCID,
            scid: Self.clientCID,
            packetNumber: 0,
            frames: [.ping, .padding(count: 40)],
            protector: clientHandshakeKeys
        )
        _ = try await server.handleDatagram(handshake)
        #expect(sent.list.withLock(\.count) >= 4)
    }
}
