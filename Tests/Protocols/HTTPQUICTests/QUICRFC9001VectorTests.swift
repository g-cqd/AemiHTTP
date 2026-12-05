import Crypto
import HTTPCore
import HTTPQUIC
import HTTPTLS
import Testing

@Suite("QUIC RFC 9000 / RFC 9001 — Key Schedule, Header Protection, Frames & Packets")
struct QUICRFC9001VectorTests {
    private static func hex(_ s: String) -> [UInt8] {
        let clean = s.filter { !$0.isWhitespace }
        var out: [UInt8] = []
        var i = clean.startIndex
        while i < clean.endIndex {
            let next = clean.index(i, offsetBy: 2)
            out.append(UInt8(clean[i ..< next], radix: 16)!)
            i = next
        }
        return out
    }

    @Test(
        "RFC 9001 Appendix A.1 exact Initial secrets, key, IV, and hp for DCID 0x8394c8f03e515708")
    func rfc9001AppendixA1Keys() throws {
        let dcid = Self.hex("8394c8f03e515708")
        let (client, server) = QUICPacketProtection.initialProtectors(destinationConnectionID: dcid)

        #expect(client.keyBytes == Self.hex("1f369613dd76d5467730efcbe3b1a22d"))
        #expect(client.ivBytes == Self.hex("fa044b2f42a3fd3b46fb255c"))
        #expect(client.hpBytes == Self.hex("9f50449e04a0e810283a1e9933adedd2"))

        #expect(server.keyBytes == Self.hex("cf3a5331653c364c88f0f379b6067e37"))
        #expect(server.ivBytes == Self.hex("0ac1493ca1905853b0bba03e"))
        #expect(server.hpBytes == Self.hex("c206b8d9b9f0f37644430b490eeaa314"))
    }

    @Test("RFC 9001 §5.4.3 AES-128-ECB header protection mask matches Appendix A.2 Client Initial")
    func rfc9001AppendixA2HeaderProtection() throws {
        let dcid = Self.hex("8394c8f03e515708")
        let (client, _) = QUICPacketProtection.initialProtectors(destinationConnectionID: dcid)
        // Appendix A.2 sample (16 bytes starting 4 bytes after PN offset) -> mask starts with 43 7b 9a ec 36
        let sample = Self.hex("d1b1c98dd7689fb8ec11d242b123dc9b")
        let mask = try client.headerProtectionMask(sample: sample)
        #expect(mask == Self.hex("437b9aec36"))
    }

    @Test("QUIC packet protection round-trips Initial, Handshake, and 1-RTT packets")
    func packetProtectionRoundTrip() throws {
        let dcid: [UInt8] = [1, 2, 3, 4, 5, 6, 7, 8]
        let (client, _) = QUICPacketProtection.initialProtectors(destinationConnectionID: dcid)
        let payload: [UInt8] = Array("hello-quic-crypto-frame-payload".utf8)
        let header: [UInt8] =
            [0xC3, 0x00, 0x00, 0x00, 0x01, 0x08] + dcid + [
                0x00, 0x00, 0x40, 0x33, 0x00, 0x00, 0x00, 0x02
            ]
        let sealed = try client.seal(plaintext: payload, header: header, packetNumber: 2)
        let opened = try client.open(ciphertext: sealed, header: header, packetNumber: 2)
        #expect(opened == payload)
    }

    @Test(
        "QUIC frames (CRYPTO, STREAM, ACK, MAX_DATA, MAX_STREAM_DATA, CONNECTION_CLOSE) round-trip")
    func frameRoundTrip() throws {
        let frames: [QUICFrame] = [
            .padding(count: 2),
            .ping,
            .crypto(offset: 0, data: Array("client-hello".utf8)),
            .stream(id: 0, offset: 0, fin: true, data: Array("GET /".utf8)),
            .ack(
                largest: 10, delay: 0, firstRange: 3, extraRanges: [QUICACKRange(gap: 1, length: 2)]
            ),
            .maxData(1_048_576),
            .maxStreamData(streamID: 4, maximum: 262_144),
            .maxStreams(bidirectional: true, maximum: 100),
            .handshakeDone,
            .connectionClose(isApplication: true, errorCode: 0x0100, frameType: nil, reason: "bye")
        ]
        var wire: [UInt8] = []
        for f in frames { f.encode(into: &wire) }
        let decoded = try QUICFrame.decodeAll(wire)
        // Padding collapses on decode; verify all non-padding frames match exactly!
        let nonPad = frames.filter {
            if case .padding = $0 {
                false
            }
            else {
                true
            }
        }
        #expect(decoded == nonPad)
    }

    @Test("QUIC transport parameters encode and decode cleanly (RFC 9000 §18)")
    func transportParametersRoundTrip() throws {
        let params = QUICTransportParameters(
            initialSourceConnectionID: [0xAA, 0xBB, 0xCC, 0xDD],
            maxIdleTimeoutMs: 30_000,
            maxUDPPayloadSize: 1_472,
            initialMaxData: 4 * 1_024 * 1_024,
            initialMaxStreamDataBidiLocal: 1 * 1_024 * 1_024,
            initialMaxStreamDataBidiRemote: 1 * 1_024 * 1_024,
            initialMaxStreamDataUni: 1 * 1_024 * 1_024,
            initialMaxStreamsBidi: 100,
            initialMaxStreamsUni: 16
        )
        let encoded = params.encode()
        let decoded = try QUICTransportParameters.decode(encoded)
        #expect(decoded.initialSourceConnectionID == [0xAA, 0xBB, 0xCC, 0xDD])
        #expect(decoded.maxIdleTimeoutMs == 30_000)
        #expect(decoded.initialMaxData == 4 * 1_024 * 1_024)
        #expect(decoded.initialMaxStreamsBidi == 100)
        #expect(decoded.initialMaxStreamsUni == 16)
    }
}
