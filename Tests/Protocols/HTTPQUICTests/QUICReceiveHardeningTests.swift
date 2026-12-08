import Crypto
import HTTPCore
import HTTPTLS
import HTTPTransport
import Synchronization
import Testing

@testable import HTTPQUIC

/// RFC 9001 §5.5 and RFC 9000 §12.2: a packet that fails authentication is noise from anyone who can
/// put a datagram on the path; it is discarded, never a reason to close the connection.
@Suite("QUIC receive path discards what it cannot authenticate")
struct QUICReceiveHardeningTests {
    private static let cid = Array(repeating: UInt8(0x5A), count: 8)
    private static let keys = QUICPacketProtection(
        suite: .aes128GcmSha256,
        trafficSecret: SymmetricKey(size: .bits256)
    )

    private static func shortPacket(_ frames: [QUICFrame], number: UInt64) throws -> [UInt8] {
        try QUICPacketCodec.encodeShortHeader(
            dcid: cid,
            packetNumber: number,
            frames: frames,
            protector: keys
        )
    }

    private static func decode(_ datagram: [UInt8]) throws -> [QUICDecodedPacket] {
        try QUICPacketCodec.decodeDatagram(
            datagram,
            localCIDLength: cid.count,
            initialProtector: nil,
            handshakeProtector: nil,
            applicationProtector: keys,
            largestReceived: [:]
        )
    }

    @Test("A 1-RTT packet whose tag does not verify is discarded, not an error")
    func forgedShortPacketIsDiscarded() throws {
        var forged = try Self.shortPacket([.ping, .padding(count: 40)], number: 7)
        forged[forged.count - 1] ^= 0x01
        #expect(try Self.decode(forged).isEmpty)
    }

    @Test("Random bytes shaped like a 1-RTT packet are discarded, not an error")
    func randomShortPacketIsDiscarded() throws {
        var noise = [UInt8](repeating: 0, count: 64)
        for index in noise.indices { noise[index] = UInt8(truncatingIfNeeded: index &* 151 &+ 17) }
        noise[0] = 0x40 | (noise[0] & 0x3F)
        #expect(try Self.decode(noise).isEmpty)
    }

    @Test("An authentic 1-RTT packet still decodes")
    func authenticShortPacketDecodes() throws {
        let packet = try Self.shortPacket([.ping, .padding(count: 40)], number: 7)
        let decoded = try Self.decode(packet)
        #expect(decoded.count == 1)
    }

    // MARK: - New sessions (RFC 9000 §7.2, §14.1, §17.2)

    /// A client Initial: long header, type 0, QUIC v1, the connection IDs, a token of fewer than
    /// 64 bytes (a one-byte length), then padding.
    private static func initial(
        dcid: [UInt8], scid: [UInt8], size: Int, version: UInt32 = 1, token: [UInt8] = []
    ) -> [UInt8] {
        var bytes: [UInt8] = [0xC3]
        bytes += withUnsafeBytes(of: version.bigEndian, Array.init)
        bytes.append(UInt8(dcid.count))
        bytes += dcid
        bytes.append(UInt8(scid.count))
        bytes += scid
        bytes.append(UInt8(token.count))
        bytes += token
        while bytes.count < size { bytes.append(UInt8(truncatingIfNeeded: bytes.count &* 31)) }
        return bytes
    }

    @Test("A new session needs a v1 Initial of at least 1,200 bytes with valid connection IDs")
    func newSessionAdmission() {
        let dcid = Array(repeating: UInt8(0x11), count: 8)
        let scid = Array(repeating: UInt8(0x22), count: 4)
        let accepted = QUICPacketCodec.newInitial(
            in: Self.initial(dcid: dcid, scid: scid, size: 1_200)
        )
        #expect(accepted?.destinationConnectionID == dcid)
        #expect(accepted?.sourceConnectionID == scid)
        #expect(accepted?.token.isEmpty == true)
        let token = Array(repeating: UInt8(0x33), count: 40)
        let echoed = QUICPacketCodec.newInitial(
            in: Self.initial(dcid: dcid, scid: scid, size: 1_200, token: token)
        )
        #expect(echoed?.token == token)
        // A token length running past the datagram (two-byte varint 0x7FFF).
        var overlong = Self.initial(dcid: dcid, scid: scid, size: 1_200)
        overlong.replaceSubrange(19 ..< 20, with: [0x7F, 0xFF])
        let rejected: [[UInt8]] = [
            Self.initial(dcid: dcid, scid: scid, size: 1_199),
            Self.initial(dcid: Array(repeating: 1, count: 7), scid: scid, size: 1_200),
            Self.initial(dcid: Array(repeating: 1, count: 21), scid: scid, size: 1_200),
            Self.initial(dcid: dcid, scid: Array(repeating: 2, count: 21), size: 1_200),
            Self.initial(dcid: dcid, scid: scid, size: 1_200, version: 2),
            [0x40] + Array(repeating: 0, count: 1_300),
            overlong
        ]
        for datagram in rejected {
            #expect(QUICPacketCodec.newInitial(in: datagram) == nil)
        }
    }

    @Test("An Initial that does not authenticate is reported as such, so no session is kept")
    func junkInitialAuthenticatesNothing() async throws {
        let dcid = Array(repeating: UInt8(0x11), count: 8)
        let connection = PortableQUICServerConnection(
            peer: TransportAddress(host: "127.0.0.1", port: 4_433),
            clientOriginalDCID: dcid,
            peerConnectionID: [0x22],
            identitySelector: NoHandshake(),
            alpnProtocols: ["h3"]
        ) { _ in
            // Nothing is sent for a datagram that does not authenticate.
        }
        let outcome = try await connection.handleDatagram(
            Self.initial(dcid: dcid, scid: [0x22], size: 1_200)
        )
        #expect(!outcome.authenticated)
        #expect(!outcome.becameReady)
    }

    // MARK: - Frames by packet type (RFC 9000 §12.4)

    @Test(
        "Only PADDING, PING, ACK, CRYPTO and transport CONNECTION_CLOSE ride Initial and Handshake")
    func framesPermittedBeforeOneRTT() {
        let early: [QUICFrame] = [
            .padding(count: 1), .ping, .crypto(offset: 0, data: [1]),
            .ack(largest: 1, delay: 0, firstRange: 0, extraRanges: []),
            .connectionClose(isApplication: false, errorCode: 0x0A, frameType: 0, reason: "")
        ]
        let oneRTTOnly: [QUICFrame] = [
            .stream(id: 0, offset: 0, fin: true, data: [1]), .maxData(1), .handshakeDone,
            .resetStream(streamID: 0, errorCode: 0, finalSize: 0),
            .maxStreams(bidirectional: true, maximum: 1),
            .connectionClose(isApplication: true, errorCode: 0, frameType: nil, reason: "")
        ]
        for space in [QUICPacketSpace.initial, .handshake] {
            for frame in early { #expect(frame.isPermitted(in: space)) }
            for frame in oneRTTOnly { #expect(!frame.isPermitted(in: space)) }
        }
        for frame in early + oneRTTOnly { #expect(frame.isPermitted(in: .application)) }
    }

    @Test("A server refuses a STREAM frame in an Initial packet with PROTOCOL_VIOLATION")
    func serverRefusesStreamDataInInitial() async throws {
        let connection = PortableQUICServerConnection(
            peer: TransportAddress(host: "127.0.0.1", port: 4_433),
            clientOriginalDCID: Array(repeating: 0x11, count: 8),
            peerConnectionID: [0x22],
            identitySelector: NoHandshake(),
            alpnProtocols: ["h3"]
        ) { _ in
            // Nothing leaves in this test.
        }
        let injected = QUICFrame.stream(id: 0, offset: 0, fin: true, data: Array("GET".utf8))
        let refused = QUICProtocolError.transport(
            .protocolViolation,
            "frame not allowed in this packet type"
        )
        await #expect(throws: refused) {
            try await connection.processFrames([injected], space: .initial)
        }
    }

    // MARK: - Acknowledgements and duplicates (RFC 9000 §12.3, §13.2)

    @Test("A server acknowledges exactly the 1-RTT packets it received, gaps included")
    func serverAcknowledgesRanges() async throws {
        let server = OneRTTServer.make()
        for number: UInt64 in [0, 1, 5] { try await server.receivePing(number) }
        // The ACK Delay field reports real elapsed time; the ranges are what is under test here.
        guard case .ack(let largest, _, let firstRange, let extra) = server.lastAck() else {
            Issue.record("expected an ACK")
            return
        }
        #expect(largest == 5)
        #expect(firstRange == 0)
        #expect(extra == [QUICACKRange(gap: 2, length: 1)])
    }

    @Test("A replayed 1-RTT packet is not processed again")
    func duplicatePacketIsIgnored() async throws {
        let server = OneRTTServer.make()
        try await server.receivePing(3)
        try await server.receivePing(4)
        let afterFirst = server.sent.list.withLock(\.count)
        // Processed again, packet 3 would be out of order and force an immediate ACK (§13.2.1).
        try await server.receivePing(3)
        #expect(server.sent.list.withLock(\.count) == afterFirst)
    }

    @Test("A server closes with PROTOCOL_VIOLATION on an ACK for a packet it never sent (§13.1)")
    func ackOfUnsentPacketCloses() async throws {
        let server = OneRTTServer.make()
        let forged = QUICFrame.ack(largest: 1_000, delay: 0, firstRange: 0, extraRanges: [])
        let refused = QUICProtocolError.transport(.protocolViolation, "ACK of an unsent packet")
        await #expect(throws: refused) {
            try await server.connection.processFrames([forged], space: .application)
        }
    }

    @Test(
        "A server closes with CRYPTO_BUFFER_EXCEEDED on CRYPTO data far past the handshake (§7.5)")
    func cryptoFarAheadCloses() async throws {
        let server = OneRTTServer.make()
        let flood = QUICFrame.crypto(offset: 1 << 20, data: Array(repeating: 0, count: 1_000))
        await #expect(throws: QUICProtocolError.self) {
            try await server.connection.processFrames([flood], space: .initial)
        }
        let closed = server.connection.core.withLock(\.closed)
        #expect(closed)
    }

    @Test("A stream fragment flood closes the connection rather than silently dropping data")
    func streamFragmentFloodCloses() async throws {
        let server = OneRTTServer.make()
        var frames: [QUICFrame] = []
        for index in 1 ... QUICByteReassembler.streamMaxGaps + 1 {
            frames.append(.stream(id: 0, offset: UInt64(index * 2), fin: false, data: [1]))
        }
        await #expect(throws: QUICProtocolError.self) {
            try await server.connection.processFrames(frames, space: .application)
        }
        let closed = server.connection.core.withLock(\.closed)
        #expect(closed)
    }
}
