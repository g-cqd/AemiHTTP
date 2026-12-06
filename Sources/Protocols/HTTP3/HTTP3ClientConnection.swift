//
//  HTTP3ClientConnection.swift
//  HTTP3
//
//  RFC 9114 — the sans-I/O HTTP/3 client connection engine. Pure per-stream state machine mirroring
//  ``HTTP3Connection``: queues client control (0x00) + QPACK encoder (0x02) + QPACK decoder (0x03)
//  unidirectional streams and initial SETTINGS at init, encodes outbound requests onto client-
//  initiated bidirectional streams (0, 4, 8, …), decodes server SETTINGS / GOAWAY and per-stream
//  response HEADERS / 1xx / DATA / trailers via ``QPACKDecoder`` + ``HTTP3FrameDecoder``.
//  Zero platform dependencies — runs identically on Apple `Network.framework`, Linux QUIC, or fakes.
//

public import HTTPCore
internal import QPACK

/// A sans-I/O HTTP/3 client connection (RFC 9114): send requests onto QUIC bidi streams, feed
/// per-stream inbound octets, drain role/id-addressed actions, and collect response events.
public struct HTTP3ClientConnection {
    /// A high-level event surfaced to the client driver.
    public enum Event: Sendable, Equatable {
        /// Final response headers (`status >= 200`) arrived on `streamID`.
        case responseHead(streamID: QUICStreamID, status: HTTPStatus, headers: HTTPFields)
        /// Informational `1xx` headers arrived on `streamID` (RFC 9114 §4.1).
        case informational(streamID: QUICStreamID, status: HTTPStatus, headers: HTTPFields)
        /// A decoded DATA chunk arrived on `streamID`.
        case responseData(streamID: QUICStreamID, bytes: [UInt8])
        /// Trailing headers arrived on `streamID` (RFC 9114 §4.1).
        case responseTrailers(streamID: QUICStreamID, headers: HTTPFields)
        /// The server closed `streamID` cleanly (FIN).
        case responseEnd(streamID: QUICStreamID)
        /// The server sent GOAWAY: streams with ID >= `streamID` were not processed and may be retried.
        case goAway(streamID: QUICStreamID)
    }

    private struct InboundStream {
        var role: HTTP3StreamRole?
        var buffer: [UInt8] = []
        var offset: Int = 0
        var receivedFinalHeaders = false
    }

    private var outboundActions: [HTTP3Connection.Action] = []
    private var inboundStreams: [QUICStreamID: InboundStream] = [:]
    private var activeRequests: Set<QUICStreamID> = []
    private var serverControlStream: QUICStreamID?
    private var serverQpackEncoderStream: QUICStreamID?
    private var serverQpackDecoderStream: QUICStreamID?
    private var sawServerSettings = false
    private var peerSettings = HTTP3Settings()
    private var localSettings = HTTP3Settings()
    private var qpackEncoder = QPACKEncoder()
    private var qpackDecoder: QPACKDecoder
    private var frameDecoder: HTTP3FrameDecoder
    private var receivedGoAway = false
    private var closed = false

    /// Whether another request stream may be opened on this connection.
    public var canOpenStream: Bool { !receivedGoAway && !closed }

    /// Number of currently active request streams.
    public var activeStreamCount: Int { activeRequests.count }

    /// Creates an HTTP/3 client connection and queues initial unidirectional streams (control +
    /// SETTINGS, QPACK encoder, QPACK decoder — RFC 9114 §6.2).
    public init(limits: HTTPLimits = .default) {
        self.qpackDecoder = QPACKDecoder(limits: limits)
        self.frameDecoder = HTTP3FrameDecoder(
            maxFrameSize: max(65_536, limits.maxHeaderListSize),
            maxDataFrameSize: max(1_048_576, limits.maxBodySize)
        )
        var controlBytes: [UInt8] = []
        QUICVarint.encode(0x00, into: &controlBytes)  // Control stream type
        HTTP3FrameWriter.append(
            .settings, payload: localSettings.encodePayload(), to: &controlBytes
        )
        outboundActions.append(.openUniStream(role: .control, preamble: controlBytes))

        var encBytes: [UInt8] = []
        QUICVarint.encode(0x02, into: &encBytes)  // QPACK encoder stream type
        outboundActions.append(.openUniStream(role: .qpackEncoder, preamble: encBytes))

        var decBytes: [UInt8] = []
        QUICVarint.encode(0x03, into: &decBytes)  // QPACK decoder stream type
        outboundActions.append(.openUniStream(role: .qpackDecoder, preamble: decBytes))
    }

    /// Drains queued outbound QUIC actions.
    public mutating func outbound() -> [HTTP3Connection.Action] {
        var drained: [HTTP3Connection.Action] = []
        swap(&drained, &outboundActions)
        return drained
    }

    /// Encodes `request` (and optional initial `body`) as HTTP/3 `HEADERS` + `DATA` frames on a
    /// client-initiated bidirectional `streamID`.
    public mutating func sendRequest(
        streamID: QUICStreamID,
        request: HTTPRequest,
        body: [UInt8] = [],
        endStream: Bool = true
    ) throws(HTTP3Error) {
        guard canOpenStream else {
            throw .connection(.h3RequestRejected, "HTTP/3 connection cannot open another stream")
        }
        guard streamID.isClientInitiated, streamID.isBidirectional else {
            throw .connection(
                .h3IdError, "HTTP/3 client requests require client-initiated bidi stream IDs"
            )
        }
        let headerBlock = qpackEncoder.encode(Self.encodeRequestFields(request))
        var wire = HTTP3FrameWriter.frame(.headers, payload: headerBlock)
        if !body.isEmpty {
            HTTP3FrameWriter.append(.data, payload: body, to: &wire)
        }
        outboundActions.append(.send(stream: .id(streamID), bytes: wire, fin: endStream))
        activeRequests.insert(streamID)
        inboundStreams[streamID] = InboundStream(role: .request)
    }

    /// Appends a streamed `DATA` frame (and optional FIN) onto an open request stream.
    public mutating func sendData(
        streamID: QUICStreamID,
        bytes: [UInt8],
        endStream: Bool = false
    ) throws(HTTP3Error) {
        guard activeRequests.contains(streamID) else {
            throw .connection(.h3GeneralProtocolError, "stream \(streamID) is not open")
        }
        let wire = bytes.isEmpty ? [] : HTTP3FrameWriter.frame(.data, payload: bytes)
        outboundActions.append(.send(stream: .id(streamID), bytes: wire, fin: endStream))
    }

    /// Queues an RFC 9218 §7.2 `PRIORITY_UPDATE` frame (`0xF0700`) on the client control stream
    /// to dynamically reprioritize `streamID`.
    public mutating func sendPriorityUpdate(
        streamID: QUICStreamID,
        priority: HTTPPriority
    ) {
        var payload: [UInt8] = []
        QUICVarint.encode(streamID.rawValue, into: &payload)
        payload.append(contentsOf: priority.fieldValue.utf8)
        let frame = HTTP3FrameWriter.frame(.priorityUpdateRequest, payload: payload)
        outboundActions.append(.send(stream: .role(.control), bytes: frame, fin: false))
    }

    /// Cancels `streamID` with `H3_REQUEST_CANCELLED` (RFC 9114 §8.1).
    public mutating func cancelStream(_ streamID: QUICStreamID) {
        activeRequests.remove(streamID)
        inboundStreams.removeValue(forKey: streamID)
        outboundActions.append(
            .resetStream(streamID: streamID, errorCode: HTTP3ErrorCode.h3RequestCancelled.rawValue)
        )
    }

    /// Sends client `GOAWAY` and marks the connection closed to new streams.
    public mutating func beginShutdown() {
        guard !closed else {
            return
        }
        closed = true
        var payload: [UInt8] = []
        QUICVarint.encode(0, into: &payload)
        let frame = HTTP3FrameWriter.frame(.goAway, payload: payload)
        outboundActions.append(.send(stream: .role(.control), bytes: frame, fin: false))
    }

    /// Feeds inbound bytes delivered by QUIC on `streamID`, returning high-level client events.
    public mutating func receive(  // swiftlint:disable:this cyclomatic_complexity
        streamID: QUICStreamID,
        bytes: some Collection<UInt8>,
        fin: Bool
    ) throws(HTTP3Error) -> [Event] {
        var stream =
            inboundStreams[streamID]
            ?? InboundStream(role: streamID.isBidirectional ? .request : nil)
        if !bytes.isEmpty {
            stream.buffer.append(contentsOf: bytes)
        }
        var events: [Event] = []

        // Unidirectional streams start with a variable-length Stream Type (RFC 9114 §6.2).
        if stream.role == nil {
            let startOffset = stream.offset
            let parsed: (type: UInt64, consumed: Int)? = stream.buffer.withUnsafeBytes { raw in
                var reader = unsafe ByteReader(raw, startingAt: startOffset)
                let before = reader.remaining
                guard let rawType = QUICVarint.decode(&reader) else {
                    return nil
                }
                return (rawType, before - reader.remaining)
            }
            guard let parsed else {
                if fin, !stream.buffer.isEmpty {
                    throw .connection(.h3FrameError, "truncated unidirectional stream type")
                }
                inboundStreams[streamID] = stream
                return []
            }
            stream.offset += parsed.consumed
            let role = HTTP3StreamRole(streamType: parsed.type)
            stream.role = role
            switch role {
                case .control:
                    guard serverControlStream == nil else {
                        throw .connection(.h3StreamCreationError, "duplicate server control stream")
                    }
                    serverControlStream = streamID
                case .qpackEncoder:
                    guard serverQpackEncoderStream == nil else {
                        throw .connection(.h3StreamCreationError, "duplicate QPACK encoder stream")
                    }
                    serverQpackEncoderStream = streamID
                case .qpackDecoder:
                    guard serverQpackDecoderStream == nil else {
                        throw .connection(.h3StreamCreationError, "duplicate QPACK decoder stream")
                    }
                    serverQpackDecoderStream = streamID
                case .push, .reserved, .request:
                    break
            }
        }

        switch stream.role {
            case .control:
                if fin {
                    throw .connection(.h3ClosedCriticalStream, "server closed control stream")
                }
                try drainControlFrames(&stream, into: &events)
                inboundStreams[streamID] = stream

            case .qpackEncoder, .qpackDecoder:
                if fin { throw .connection(.h3ClosedCriticalStream, "server closed QPACK stream") }
                stream.buffer.removeAll(keepingCapacity: true)
                stream.offset = 0
                inboundStreams[streamID] = stream

            case .request:
                try drainRequestStreamFrames(
                    streamID: streamID, stream: &stream, fin: fin, into: &events
                )
                if fin {
                    activeRequests.remove(streamID)
                    inboundStreams.removeValue(forKey: streamID)
                }
                else {
                    inboundStreams[streamID] = stream
                }

            case .push, .reserved, .none:
                stream.buffer.removeAll(keepingCapacity: true)
                stream.offset = 0
                if !fin { inboundStreams[streamID] = stream }
        }
        return events
    }

    // MARK: - Frame processing

    private mutating func nextFrames(
        from stream: inout InboundStream
    ) throws(HTTP3Error) -> [HTTP3FrameDecoder.Frame] {
        let startOffset = stream.offset
        var frames: [HTTP3FrameDecoder.Frame] = []
        let remainingAfter: Int = try stream.buffer
            .withUnsafeBytes { raw -> Result<Int, HTTP3Error> in
                Result { () throws(HTTP3Error) in
                    var reader = unsafe ByteReader(raw, startingAt: startOffset)
                    while let frame = try frameDecoder.nextFrame(&reader) {
                        frames.append(frame)
                    }
                    return reader.remaining
                }
            }
            .get()
        stream.offset = stream.buffer.count - remainingAfter
        if stream.offset == stream.buffer.count {
            stream.buffer.removeAll(keepingCapacity: true)
            stream.offset = 0
        }
        else if stream.offset > 65_536 {
            stream.buffer.removeFirst(stream.offset)
            stream.offset = 0
        }
        return frames
    }

    private mutating func drainControlFrames(
        _ stream: inout InboundStream,
        into events: inout [Event]
    ) throws(HTTP3Error) {
        for frame in try nextFrames(from: &stream) {
            if !sawServerSettings {
                guard frame.type == .settings else {
                    throw .connection(
                        .h3MissingSettings, "first frame on control stream must be SETTINGS"
                    )
                }
                sawServerSettings = true
                try frame.payload
                    .withUnsafeBytes { raw -> Result<Void, HTTP3Error> in
                        Result { () throws(HTTP3Error) in try peerSettings.apply(unsafe raw.bytes) }
                    }
                    .get()
                continue
            }
            switch frame.type {
                case .settings:
                    throw .connection(.h3FrameUnexpected, "second SETTINGS frame on control stream")
                case .goAway:
                    let id: UInt64? = frame.payload.withUnsafeBytes { raw in
                        var reader = unsafe ByteReader(raw)
                        return QUICVarint.decode(&reader)
                    }
                    guard let id else {
                        throw .connection(.h3FrameError, "malformed GOAWAY payload")
                    }
                    receivedGoAway = true
                    events.append(.goAway(streamID: QUICStreamID(id)))
                case .data, .headers, .pushPromise:
                    throw .connection(.h3FrameUnexpected, "request frame on control stream")
                default:
                    // Ignore unknown/grease frames (RFC 9114 §7.2.8).
                    break
            }
        }
    }

    // swiftlint:disable:next cyclomatic_complexity
    private mutating func drainRequestStreamFrames(
        streamID: QUICStreamID,
        stream: inout InboundStream,
        fin: Bool,
        into events: inout [Event]
    ) throws(HTTP3Error) {
        for frame in try nextFrames(from: &stream) {
            switch frame.type {
                case .headers:
                    let fields: [HeaderField]
                    do {
                        fields = try frame.payload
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
        if fin {
            guard stream.offset == stream.buffer.count else {
                throw .connection(.h3FrameError, "truncated HTTP/3 frame at FIN")
            }
            events.append(.responseEnd(streamID: streamID))
        }
    }

    private static func encodeRequestFields(_ request: HTTPRequest) -> [HeaderField] {
        var fields: [HeaderField] = [
            HeaderField(name: ":method", value: request.method.rawValue),
            HeaderField(name: ":scheme", value: request.scheme ?? "https"),
            HeaderField(name: ":path", value: request.path.isEmpty ? "/" : request.path)
        ]
        if let authority = request.authority ?? request.effectiveAuthority {
            fields.append(HeaderField(name: ":authority", value: authority))
        }
        for field in request.headerFields {
            let lower = field.name.canonicalName
            if lower == "connection" || lower == "keep-alive" || lower == "proxy-connection"
                || lower == "transfer-encoding" || lower == "upgrade" || lower == "host"
            {
                continue
            }
            fields.append(HeaderField(name: lower, value: field.value))
        }
        return fields
    }
}
