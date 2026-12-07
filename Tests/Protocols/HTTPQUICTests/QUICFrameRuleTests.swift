import HTTPCore
import Synchronization
import Testing

@testable import HTTPQUIC

/// RFC 9000 §19 (`docs/standards/rfc9000.txt`): frames a server must refuse, and their errors.
///
/// Mirrors the h3spec "QUIC servers" rows for §19.5–§19.20.
@Suite("QUIC frame rules: the mandated error for each refused frame")
struct QUICFrameRuleTests {
    private static func code(of frame: QUICFrame) async -> QUICTransportErrorCode? {
        let server = OneRTTServer.make()
        do {
            try await server.connection.processFrames([frame], space: .application)
            return nil
        }
        catch QUICProtocolError.transport(let code, _) {
            return code
        }
        catch {
            return nil
        }
    }

    @Test(
        "Frames a server must refuse close with their mandated code",
        arguments: [
            // §19.5: STOP_SENDING for a server stream not yet created, and for a receive-only one.
            (QUICFrame.stopSending(streamID: 1, errorCode: 0), QUICTransportErrorCode.streamState),
            (.stopSending(streamID: 2, errorCode: 0), .streamState),
            // §19.10: MAX_STREAM_DATA likewise.
            (.maxStreamData(streamID: 5, maximum: 1), .streamState),
            (.maxStreamData(streamID: 2, maximum: 1), .streamState),
            // §19.7 and §19.20: frames only a server may send.
            (.newToken([1, 2, 3]), .protocolViolation),
            (.handshakeDone, .protocolViolation)
        ]
    )
    func refusedFrames(frame: QUICFrame, expected: QUICTransportErrorCode) async {
        #expect(await Self.code(of: frame) == expected)
    }

    @Test("STOP_SENDING and MAX_STREAM_DATA on a stream the client may open are accepted")
    func clientStreamFramesAreAccepted() async {
        #expect(await Self.code(of: .stopSending(streamID: 0, errorCode: 0)) == nil)
        #expect(await Self.code(of: .maxStreamData(streamID: 4, maximum: 9)) == nil)
    }

    private static func varint(_ value: UInt64) -> [UInt8] {
        var out: [UInt8] = []
        QUICVarint.encode(value, into: &out)
        return out
    }

    private static func decodingError(_ bytes: [UInt8]) -> QUICTransportErrorCode? {
        do {
            _ = try QUICFrame.decodeAll(bytes)
            return nil
        }
        catch {
            guard case .transport(let code, _) = error else {
                return nil
            }
            return code
        }
    }

    @Test("Encodings §19.11, §19.14 and §19.15 forbid are FRAME_ENCODING_ERROR")
    func encodingErrors() {
        let overLimit = (1 << 60) + 1
        #expect(Self.decodingError([0x12] + Self.varint(UInt64(overLimit))) == .frameEncoding)
        #expect(Self.decodingError([0x16] + Self.varint(UInt64(overLimit))) == .frameEncoding)
        let token = [UInt8](repeating: 0xAA, count: 16)
        // Retire Prior To (2) above Sequence Number (1).
        #expect(Self.decodingError([0x18, 0x01, 0x02, 0x04, 1, 2, 3, 4] + token) == .frameEncoding)
        // A zero-length connection ID.
        #expect(Self.decodingError([0x18, 0x01, 0x00, 0x00] + token) == .frameEncoding)
        // The largest valid values decode.
        #expect(Self.decodingError([0x12] + Self.varint(1 << 60)) == nil)
        #expect(Self.decodingError([0x18, 0x02, 0x01, 0x04, 1, 2, 3, 4] + token) == nil)
    }

    @Test("A packet without frames is PROTOCOL_VIOLATION once it authenticates (§12.4)")
    func packetWithoutFrames() throws {
        let server = OneRTTServer.make()
        // A 4-byte packet number keeps the empty payload long enough to sample (RFC 9001 §5.4.2).
        let empty = try QUICPacketCodec.encodeShortHeader(
            dcid: server.serverCID,
            packetNumber: 1 << 24,
            frames: [],
            protector: server.clientKeys
        )
        #expect(throws: QUICProtocolError.transport(.protocolViolation, "packet without frames")) {
            _ = try QUICPacketCodec.decodeDatagram(
                empty,
                localCIDLength: server.serverCID.count,
                initialProtector: nil,
                handshakeProtector: nil,
                applicationProtector: server.clientKeys,
                largestReceived: [.application: 1 << 24]
            )
        }
    }
}
