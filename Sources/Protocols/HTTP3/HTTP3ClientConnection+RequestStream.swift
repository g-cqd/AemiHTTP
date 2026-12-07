//
//  HTTP3ClientConnection+RequestStream.swift
//  HTTP3
//
//  Reading a request stream's response (RFC 9114 §4.1): DATA payload is handed over as it arrives,
//  straight from each chunk, and every other frame once it is whole. Buffering DATA until its frame
//  completed cost a copy of everything received so far per chunk, so a body sent as one large frame
//  (quic-go sends it that way) was quadratic in its size.
//

internal import HTTPCore
internal import QPACK

extension HTTP3ClientConnection {
    /// Delivers a request stream's buffered bytes: DATA payload as soon as it arrives (a frame header
    /// opens a payload run, whose bytes are handed over chunk by chunk without being buffered), and
    /// every other frame once it is complete.
    mutating func drainRequestStream(
        streamID: QUICStreamID,
        stream: inout InboundStream,
        fin: Bool,
        into events: inout [Event]
    ) throws(HTTP3Error) {
        while true {
            if stream.dataRemaining > 0 {
                let available = stream.buffer.count - stream.offset
                guard available > 0 else {
                    break
                }
                let take = Int(min(UInt64(available), stream.dataRemaining))
                events.append(
                    .responseData(
                        streamID: streamID,
                        bytes: Array(stream.buffer[stream.offset ..< stream.offset + take])
                    )
                )
                stream.offset += take
                stream.dataRemaining -= UInt64(take)
                continue
            }
            if let length = try openDataFrame(&stream) {
                stream.dataRemaining = length
                continue
            }
            // Not DATA: one complete frame, or nothing until more bytes arrive.
            guard try drainOneFrame(streamID: streamID, stream: &stream, into: &events) else {
                break
            }
        }
        compact(&stream)
        if fin {
            guard stream.dataRemaining == 0, stream.offset == stream.buffer.count else {
                throw .connection(.h3FrameError, "truncated HTTP/3 frame at FIN")
            }
            events.append(.responseEnd(streamID: streamID))
        }
    }

    /// Decodes and handles the one complete non-DATA frame at the cursor; false when none is whole yet.
    private mutating func drainOneFrame(
        streamID: QUICStreamID,
        stream: inout InboundStream,
        into events: inout [Event]
    ) throws(HTTP3Error) -> Bool {
        let startOffset = stream.offset
        let frame: HTTP3FrameDecoder.Frame? = try stream.buffer
            .withUnsafeBytes { raw -> Result<(HTTP3FrameDecoder.Frame, Int)?, HTTP3Error> in
                Result { () throws(HTTP3Error) in
                    var reader = unsafe ByteReader(raw, startingAt: startOffset)
                    let before = reader.remaining
                    guard let frame = try frameDecoder.nextFrame(&reader) else {
                        return nil
                    }
                    return (frame, before - reader.remaining)
                }
            }
            .get()
            .map { frame, consumed in
                stream.offset += consumed
                return frame
            }
        guard let frame else {
            return false
        }
        try handleRequestFrame(frame, streamID: streamID, stream: &stream, into: &events)
        return true
    }

    /// Consumes the header of a DATA frame at the cursor and returns its payload length, or `nil`
    /// when the next frame is not DATA or its header has not fully arrived.
    private func openDataFrame(_ stream: inout InboundStream) throws(HTTP3Error) -> UInt64? {
        let startOffset = stream.offset
        let header: (length: UInt64, consumed: Int)? = try stream.buffer
            .withUnsafeBytes { raw -> Result<(length: UInt64, consumed: Int)?, HTTP3Error> in
                Result { () throws(HTTP3Error) in
                    var reader = unsafe ByteReader(raw, startingAt: startOffset)
                    let before = reader.remaining
                    guard let type = QUICVarint.decode(&reader),
                        type == HTTP3FrameType.data.rawValue,
                        let length = QUICVarint.decode(&reader)
                    else {
                        return nil
                    }
                    guard length <= UInt64(frameDecoder.dataFrameLimit) else {
                        throw .connection(
                            .h3ExcessiveLoad,
                            "frame payload exceeds the accepted maximum"
                        )
                    }
                    return (length, before - reader.remaining)
                }
            }
            .get()
        guard let header else {
            return nil
        }
        stream.offset += header.consumed
        return header.length
    }

    /// Drops consumed bytes so the buffer holds only what is still unread.
    func compact(_ stream: inout InboundStream) {
        if stream.offset == stream.buffer.count {
            stream.buffer.removeAll(keepingCapacity: true)
            stream.offset = 0
        }
        else if stream.offset > 65_536 {
            stream.buffer.removeFirst(stream.offset)
            stream.offset = 0
        }
    }

    private mutating func handleRequestFrame(
        _ frame: HTTP3FrameDecoder.Frame,
        streamID: QUICStreamID,
        stream: inout InboundStream,
        into events: inout [Event]
    ) throws(HTTP3Error) {
        switch frame.type {
            case .headers:
                try handleResponseHeaders(
                    frame.payload,
                    streamID: streamID,
                    stream: &stream,
                    into: &events
                )

            case .data:
                if !frame.payload.isEmpty {
                    events.append(.responseData(streamID: streamID, bytes: frame.payload))
                }

            case .settings, .goAway, .cancelPush, .maxPushID:
                throw .connection(.h3FrameUnexpected, "control frame on request stream")

            default:
                break
        }
    }

    /// A HEADERS frame on a request stream: the response head, an informational response, or the
    /// trailers once the final head has arrived (RFC 9114 §4.1).
    private mutating func handleResponseHeaders(
        _ payload: [UInt8],
        streamID: QUICStreamID,
        stream: inout InboundStream,
        into events: inout [Event]
    ) throws(HTTP3Error) {
        let fields: [HeaderField]
        do {
            fields =
                try payload
                .withUnsafeBytes { raw -> Result<[HeaderField], QPACKError> in
                    Result { () throws(QPACKError) in
                        try qpackDecoder.decode(unsafe raw.bytes)
                    }
                }
                .get()
        }
        catch {
            throw .connection(.h3MessageError, "QPACK decode failed: \(error)")
        }
        if stream.receivedFinalHeaders {
            var trailers = HTTPFields()
            for field in fields {
                if let f = HTTPField(name: field.name, value: field.value) {
                    trailers.append(f)
                }
            }
            events.append(.responseTrailers(streamID: streamID, headers: trailers))
        }
        else {
            var statusCode: Int?
            var headers = HTTPFields()
            for field in fields {
                if field.name == ":status" {
                    statusCode = Int(field.value)
                }
                else if !field.name.hasPrefix(":"),
                    let f = HTTPField(name: field.name, value: field.value)
                {
                    headers.append(f)
                }
            }
            guard let code = statusCode, let status = HTTPStatus(code: code) else {
                throw .connection(
                    .h3MessageError, "missing or invalid :status in HTTP/3 response"
                )
            }
            if code < 200 {
                events.append(
                    .informational(streamID: streamID, status: status, headers: headers)
                )
            }
            else {
                stream.receivedFinalHeaders = true
                events.append(
                    .responseHead(streamID: streamID, status: status, headers: headers)
                )
            }
        }
    }
}
