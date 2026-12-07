//
//  QUICFrame.swift
//  HTTPQUIC
//
//  RFC 9000 §19 — QUIC v1 wire frame encoder and decoder.
//

internal import HTTPCore

/// A decoded or outbound QUIC v1 frame (RFC 9000 §19).
public enum QUICFrame: Sendable, Equatable {
    case padding(count: Int)
    case ping
    case ack(
        largest: UInt64, delay: UInt64, firstRange: UInt64,
        extraRanges: [QUICACKRange])
    case resetStream(streamID: UInt64, errorCode: UInt64, finalSize: UInt64)
    case stopSending(streamID: UInt64, errorCode: UInt64)
    case crypto(offset: UInt64, data: [UInt8])
    case newToken([UInt8])
    case stream(id: UInt64, offset: UInt64, fin: Bool, data: [UInt8])
    case maxData(UInt64)
    case maxStreamData(streamID: UInt64, maximum: UInt64)
    case maxStreams(bidirectional: Bool, maximum: UInt64)
    case dataBlocked(UInt64)
    case streamDataBlocked(streamID: UInt64, limit: UInt64)
    case streamsBlocked(bidirectional: Bool, limit: UInt64)
    case newConnectionID(sequence: UInt64, retirePriorTo: UInt64, id: [UInt8], resetToken: [UInt8])
    case retireConnectionID(UInt64)
    case pathChallenge([UInt8])
    case pathResponse([UInt8])
    case connectionClose(isApplication: Bool, errorCode: UInt64, frameType: UInt64?, reason: String)
    case handshakeDone

    /// Encodes this frame in wire format onto `out`.
    public func encode(into out: inout [UInt8]) {  // swiftlint:disable:this cyclomatic_complexity
        switch self {
            case .padding(let count):
                if count > 0 { out.append(contentsOf: repeatElement(0, count: count)) }
            case .ping:
                out.append(0x01)
            case .ack(let largest, let delay, let firstRange, let extraRanges):
                out.append(0x02)
                QUICVarint.encode(largest, into: &out)
                QUICVarint.encode(delay, into: &out)
                QUICVarint.encode(UInt64(extraRanges.count), into: &out)
                QUICVarint.encode(firstRange, into: &out)
                for range in extraRanges {
                    QUICVarint.encode(range.gap, into: &out)
                    QUICVarint.encode(range.length, into: &out)
                }
            case .resetStream(let sid, let code, let finalSize):
                out.append(0x04)
                QUICVarint.encode(sid, into: &out)
                QUICVarint.encode(code, into: &out)
                QUICVarint.encode(finalSize, into: &out)
            case .stopSending(let sid, let code):
                out.append(0x05)
                QUICVarint.encode(sid, into: &out)
                QUICVarint.encode(code, into: &out)
            case .crypto(let offset, let data):
                out.append(0x06)
                QUICVarint.encode(offset, into: &out)
                QUICVarint.encode(UInt64(data.count), into: &out)
                out.append(contentsOf: data)
            case .newToken(let token):
                out.append(0x07)
                QUICVarint.encode(UInt64(token.count), into: &out)
                out.append(contentsOf: token)
            case .stream(let id, let offset, let fin, let data):
                var type: UInt8 = 0x08 | 0x02  // LEN bit always set so frames coalesce cleanly
                if offset > 0 { type |= 0x04 }
                if fin { type |= 0x01 }
                out.append(type)
                QUICVarint.encode(id, into: &out)
                if offset > 0 { QUICVarint.encode(offset, into: &out) }
                QUICVarint.encode(UInt64(data.count), into: &out)
                out.append(contentsOf: data)
            case .maxData(let max):
                out.append(0x10)
                QUICVarint.encode(max, into: &out)
            case .maxStreamData(let sid, let max):
                out.append(0x11)
                QUICVarint.encode(sid, into: &out)
                QUICVarint.encode(max, into: &out)
            case .maxStreams(let bidi, let max):
                out.append(bidi ? 0x12 : 0x13)
                QUICVarint.encode(max, into: &out)
            case .dataBlocked(let limit):
                out.append(0x14)
                QUICVarint.encode(limit, into: &out)
            case .streamDataBlocked(let sid, let limit):
                out.append(0x15)
                QUICVarint.encode(sid, into: &out)
                QUICVarint.encode(limit, into: &out)
            case .streamsBlocked(let bidi, let limit):
                out.append(bidi ? 0x16 : 0x17)
                QUICVarint.encode(limit, into: &out)
            case .newConnectionID(let seq, let retire, let cid, let token):
                out.append(0x18)
                QUICVarint.encode(seq, into: &out)
                QUICVarint.encode(retire, into: &out)
                out.append(UInt8(cid.count))
                out.append(contentsOf: cid)
                out.append(contentsOf: token.prefix(16))
            case .retireConnectionID(let seq):
                out.append(0x19)
                QUICVarint.encode(seq, into: &out)
            case .pathChallenge(let data):
                out.append(0x1A)
                out.append(contentsOf: data.prefix(8))
            case .pathResponse(let data):
                out.append(0x1B)
                out.append(contentsOf: data.prefix(8))
            case .connectionClose(let isApp, let code, let frameType, let reason):
                out.append(isApp ? 0x1D : 0x1C)
                QUICVarint.encode(code, into: &out)
                if !isApp { QUICVarint.encode(frameType ?? 0, into: &out) }
                let reasonBytes = Array(reason.utf8)
                QUICVarint.encode(UInt64(reasonBytes.count), into: &out)
                out.append(contentsOf: reasonBytes)
            case .handshakeDone:
                out.append(0x1E)
        }
    }

    /// The largest stream count a MAX_STREAMS or STREAMS_BLOCKED frame may carry (RFC 9000 §4.6).
    static let maximumStreamCount: UInt64 = 1 << 60

    // swiftlint:disable cyclomatic_complexity
    /// Decodes all QUIC frames from a decrypted packet payload.
    public static func decodeAll(_ payload: [UInt8]) throws(QUICProtocolError) -> [Self] {
        var frames: [Self] = []
        // swiftlint:disable:next closure_body_length
        try payload.withUnsafeBytes { raw -> Result<Void, QUICProtocolError> in
            // swiftlint:disable:next closure_body_length
            Result { () throws(QUICProtocolError) in
                var reader = unsafe ByteReader(raw)
                while reader.remaining > 0 {
                    guard let frameType = QUICVarint.decode(&reader) else {
                        throw .malformedFrame("truncated frame type")
                    }
                    switch frameType {
                        case 0x00:  // PADDING
                            while reader.remaining > 0, reader.peek() == 0 { _ = reader.readByte() }
                        case 0x01:
                            frames.append(.ping)
                        case 0x02, 0x03:  // ACK / ACK+ECN
                            guard let largest = QUICVarint.decode(&reader),
                                let delay = QUICVarint.decode(&reader),
                                let rangeCount = QUICVarint.decode(&reader),
                                let firstRange = QUICVarint.decode(&reader)
                            else { throw .malformedFrame("truncated ACK") }
                            var extra: [QUICACKRange] = []
                            for _ in 0 ..< min(rangeCount, 4_096) {
                                guard let g = QUICVarint.decode(&reader),
                                    let l = QUICVarint.decode(&reader)
                                else {
                                    throw .malformedFrame("truncated ACK range")
                                }
                                extra.append(QUICACKRange(gap: g, length: l))
                            }
                            if frameType == 0x03 {
                                guard QUICVarint.decode(&reader) != nil,
                                    QUICVarint.decode(&reader) != nil,
                                    QUICVarint.decode(&reader) != nil
                                else { throw .malformedFrame("truncated ACK ECN") }
                            }
                            frames.append(
                                .ack(
                                    largest: largest,
                                    delay: delay,
                                    firstRange: firstRange,
                                    extraRanges: extra
                                )
                            )
                        case 0x04:
                            guard let sid = QUICVarint.decode(&reader),
                                let code = QUICVarint.decode(&reader),
                                let finalSize = QUICVarint.decode(&reader)
                            else { throw .malformedFrame("truncated RESET_STREAM") }
                            frames.append(
                                .resetStream(streamID: sid, errorCode: code, finalSize: finalSize)
                            )
                        case 0x05:
                            guard let sid = QUICVarint.decode(&reader),
                                let code = QUICVarint.decode(&reader)
                            else {
                                throw .malformedFrame("truncated STOP_SENDING")
                            }
                            frames.append(.stopSending(streamID: sid, errorCode: code))
                        case 0x06:
                            guard let offset = QUICVarint.decode(&reader),
                                let len = QUICVarint.decode(&reader),
                                len <= UInt64(reader.remaining)
                            else { throw .malformedFrame("truncated CRYPTO") }
                            let data = try Self.requireBytes(
                                &reader, count: Int(len), from: payload
                            )
                            frames.append(.crypto(offset: offset, data: data))
                        case 0x07:
                            guard let len = QUICVarint.decode(&reader),
                                len <= UInt64(reader.remaining)
                            else {
                                throw .malformedFrame("truncated NEW_TOKEN")
                            }
                            frames.append(
                                .newToken(
                                    try Self.requireBytes(&reader, count: Int(len), from: payload)
                                )
                            )
                        case 0x08 ... 0x0F:
                            let hasOff = (frameType & 0x04) != 0
                            let hasLen = (frameType & 0x02) != 0
                            let fin = (frameType & 0x01) != 0
                            guard let sid = QUICVarint.decode(&reader) else {
                                throw .malformedFrame("truncated STREAM id")
                            }
                            let offset: UInt64
                            if hasOff {
                                guard let o = QUICVarint.decode(&reader) else {
                                    throw .malformedFrame("truncated STREAM offset")
                                }
                                offset = o
                            }
                            else {
                                offset = 0
                            }
                            let len: Int
                            if hasLen {
                                guard let l = QUICVarint.decode(&reader),
                                    l <= UInt64(reader.remaining)
                                else {
                                    throw .malformedFrame("truncated STREAM len")
                                }
                                len = Int(l)
                            }
                            else {
                                len = reader.remaining
                            }
                            let data =
                                len == 0
                                ? [] : try Self.requireBytes(&reader, count: len, from: payload)
                            frames.append(.stream(id: sid, offset: offset, fin: fin, data: data))
                        case 0x10:
                            guard let m = QUICVarint.decode(&reader) else {
                                throw .malformedFrame("truncated MAX_DATA")
                            }
                            frames.append(.maxData(m))
                        case 0x11:
                            guard let sid = QUICVarint.decode(&reader),
                                let m = QUICVarint.decode(&reader)
                            else {
                                throw .malformedFrame("truncated MAX_STREAM_DATA")
                            }
                            frames.append(.maxStreamData(streamID: sid, maximum: m))
                        case 0x12, 0x13:
                            guard let m = QUICVarint.decode(&reader) else {
                                throw .malformedFrame("truncated MAX_STREAMS")
                            }
                            guard m <= Self.maximumStreamCount else {  // RFC 9000 §19.11
                                throw .transport(.frameEncoding, "MAX_STREAMS above 2^60")
                            }
                            frames.append(.maxStreams(bidirectional: frameType == 0x12, maximum: m))
                        case 0x14:
                            guard let l = QUICVarint.decode(&reader) else {
                                throw .malformedFrame("truncated DATA_BLOCKED")
                            }
                            frames.append(.dataBlocked(l))
                        case 0x15:
                            guard let sid = QUICVarint.decode(&reader),
                                let l = QUICVarint.decode(&reader)
                            else {
                                throw .malformedFrame("truncated STREAM_DATA_BLOCKED")
                            }
                            frames.append(.streamDataBlocked(streamID: sid, limit: l))
                        case 0x16, 0x17:
                            guard let l = QUICVarint.decode(&reader) else {
                                throw .malformedFrame("truncated STREAMS_BLOCKED")
                            }
                            guard l <= Self.maximumStreamCount else {  // RFC 9000 §19.14
                                throw .transport(.frameEncoding, "STREAMS_BLOCKED above 2^60")
                            }
                            frames.append(
                                .streamsBlocked(bidirectional: frameType == 0x16, limit: l)
                            )
                        case 0x18:
                            guard let seq = QUICVarint.decode(&reader),
                                let retire = QUICVarint.decode(&reader),
                                let cidLen = reader.readByte(),
                                Int(cidLen) + 16 <= reader.remaining
                            else { throw .malformedFrame("truncated NEW_CONNECTION_ID") }
                            // RFC 9000 §19.15: lengths 1...20, and Retire Prior To <= Sequence Number.
                            guard (1 ... 20).contains(cidLen) else {
                                throw .transport(.frameEncoding, "NEW_CONNECTION_ID length")
                            }
                            guard retire <= seq else {
                                throw .transport(.frameEncoding, "Retire Prior To above Sequence")
                            }
                            let cidCount = Int(cidLen)
                            let cid = try Self.requireBytes(&reader, count: cidCount, from: payload)
                            let token = try Self.requireBytes(&reader, count: 16, from: payload)
                            frames.append(
                                .newConnectionID(
                                    sequence: seq, retirePriorTo: retire, id: cid, resetToken: token
                                )
                            )
                        case 0x19:
                            guard let seq = QUICVarint.decode(&reader) else {
                                throw .malformedFrame("truncated RETIRE_CID")
                            }
                            frames.append(.retireConnectionID(seq))
                        case 0x1A:
                            guard reader.remaining >= 8 else {
                                throw .malformedFrame("truncated PATH_CHALLENGE")
                            }
                            frames.append(
                                .pathChallenge(
                                    try Self.requireBytes(&reader, count: 8, from: payload)
                                )
                            )
                        case 0x1B:
                            guard reader.remaining >= 8 else {
                                throw .malformedFrame("truncated PATH_RESPONSE")
                            }
                            frames.append(
                                .pathResponse(
                                    try Self.requireBytes(&reader, count: 8, from: payload)
                                )
                            )
                        case 0x1C, 0x1D:
                            let isApp = frameType == 0x1D
                            guard let code = QUICVarint.decode(&reader) else {
                                throw .malformedFrame("truncated CLOSE")
                            }
                            let ft: UInt64? = isApp ? nil : QUICVarint.decode(&reader)
                            guard let rLen = QUICVarint.decode(&reader),
                                rLen <= UInt64(reader.remaining)
                            else {
                                throw .malformedFrame("truncated CLOSE reason")
                            }
                            let reason =
                                rLen == 0
                                ? ""
                                : String(
                                    decoding: try Self.requireBytes(
                                        &reader, count: Int(rLen), from: payload
                                    ),
                                    as: Unicode.UTF8.self
                                )
                            frames.append(
                                .connectionClose(
                                    isApplication: isApp,
                                    errorCode: code,
                                    frameType: ft,
                                    reason: reason
                                )
                            )
                        case 0x1E:
                            frames.append(.handshakeDone)
                        default:
                            throw .malformedFrame(
                                "unsupported QUIC frame type 0x\(String(frameType, radix: 16))"
                            )
                    }
                }
            }
        }
        .get()
        return frames
    }

    private static func requireBytes(
        _ reader: inout ByteReader,
        count: Int,
        from payload: [UInt8]
    ) throws(QUICProtocolError) -> [UInt8] {
        guard count > 0 else {
            return []
        }
        guard let bytes = reader.takeBytes(count, from: payload) else {
            throw .malformedFrame("truncated frame payload")
        }
        return bytes
    }
    // swiftlint:enable cyclomatic_complexity
}
