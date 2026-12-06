//
//  HTTP2ClientConnection.swift
//  HTTP2
//
//  RFC 9113 — the sans-I/O HTTP/2 client connection engine. Pure state machine mirroring
//  ``HTTP2Connection``: sends the client preface + initial SETTINGS (`ENABLE_PUSH = 0`) immediately,
//  allocates odd client stream IDs (1, 3, 5, …), HPACK-encodes outbound request headers, enforces
//  connection + per-stream flow control with pending upload queues, decodes response headers / 1xx /
//  DATA / trailers, replenishes receive windows with WINDOW_UPDATE, answers PING, and honors GOAWAY
//  and RST_STREAM. Zero sockets, zero concurrency — driven by ``HTTP2ClientDriver``.
//

internal import AemiKernel
internal import HPACK
public import HTTPCore

/// A sans-I/O HTTP/2 client connection (RFC 9113): open streams, feed inbound octets, drain outbound
/// octets, and collect response events.
public struct HTTP2ClientConnection {
    /// A high-level event surfaced to the client driver.
    public enum Event: Sendable, Equatable {
        /// Final response headers arrived on `streamID` (`status >= 200`).
        case responseHead(streamID: HTTP2StreamID, status: HTTPStatus, headers: HTTPFields)
        /// An informational `1xx` header block arrived on `streamID` (RFC 9113 §8.1).
        case informational(streamID: HTTP2StreamID, status: HTTPStatus, headers: HTTPFields)
        /// A decoded DATA chunk arrived on `streamID`.
        case responseData(streamID: HTTP2StreamID, bytes: [UInt8])
        /// Trailing headers arrived on `streamID` (RFC 9113 §8.1).
        case responseTrailers(streamID: HTTP2StreamID, headers: HTTPFields)
        /// The server closed `streamID` cleanly (`END_STREAM`).
        case responseEnd(streamID: HTTP2StreamID)
        /// The server reset `streamID` with `code` (RFC 9113 §6.4).
        case streamReset(streamID: HTTP2StreamID, code: HTTP2ErrorCode)
        /// The server sent GOAWAY: streams with ID > `lastStreamID` were not processed and may be retried.
        case goAway(lastStreamID: HTTP2StreamID, code: HTTP2ErrorCode)
    }

    private struct OutboundStream {
        var pendingData: [UInt8] = []
        var pendingOffset: Int = 0
        var endStreamQueued: Bool = false
        var localClosed: Bool = false
        var remoteClosed: Bool = false
        var receivedFinalHeaders: Bool = false
        var sendWindow: HTTP2FlowControlWindow
        var receiveUnacked: Int = 0

        var hasPendingData: Bool { pendingOffset < pendingData.count }
    }

    private var inboundBuffer: [UInt8] = []
    private var inboundOffset: Int = 0
    private var writer = HTTP2FrameWriter()
    private var decoder: HTTP2FrameDecoder
    private var hpackEncoder: HPACKEncoder
    private var hpackDecoder: HPACKDecoder
    private var headerAccumulator: HTTP2HeaderBlockAccumulator
    private var localSettings: HTTP2Settings
    private var peerSettings = HTTP2Settings()
    private var nextStreamID: UInt32 = 1
    private var streams: [HTTP2StreamID: OutboundStream] = [:]
    private var streamOrder: [HTTP2StreamID] = []
    private var connectionSendWindow = HTTP2FlowControlWindow(initialSize: 65_535)
    private var connectionReceiveUnacked: Int = 0
    private var sawServerSettings: Bool = false
    private var receivedGoAway: Bool = false
    private var closed: Bool = false

    private static let connectionReceiveTargetWindow = 4 * 1_024 * 1_024
    private static let streamReceiveTargetWindow = 1 * 1_024 * 1_024
    private static let maxClientStreamID: UInt32 = 0x7FFF_FFFF

    /// Maximum concurrent streams the server currently permits (defaults conservatively to 100 until peer SETTINGS arrives).
    public var maxConcurrentStreams: Int {
        peerSettings.maxConcurrentStreams ?? 100
    }

    /// Number of currently open streams on this connection.
    public var activeStreamCount: Int { streams.count }

    /// Whether another request stream may be opened on this connection right now.
    public var canOpenStream: Bool {
        !receivedGoAway && !closed && nextStreamID <= Self.maxClientStreamID
            && streams.count < maxConcurrentStreams
    }

    /// Creates a client connection and immediately queues the RFC 9113 §3.4 client preface,
    /// initial `SETTINGS` (`ENABLE_PUSH = 0`, 1 MiB stream window), and connection `WINDOW_UPDATE` (4 MiB).
    public init(limits: HTTPLimits = .default) {
        var initial = HTTP2Settings()
        initial.enablePush = false
        initial.initialWindowSize = Self.streamReceiveTargetWindow
        initial.maxFrameSize = 16_384
        self.localSettings = initial
        self.decoder = HTTP2FrameDecoder(maxFrameSize: initial.maxFrameSize)
        self.hpackEncoder = HPACKEncoder(maxDynamicTableSize: 4_096)
        self.hpackDecoder = HPACKDecoder(maxDynamicTableSize: 4_096, limits: limits)
        self.headerAccumulator = HTTP2HeaderBlockAccumulator(
            maxContinuationFrames: 8,
            maxBlockSize: max(65_536, limits.maxHeaderListSize)
        )
        writer.writeRaw(HTTP2ConnectionPreface.client)
        writer.writeFrame(.settings, payload: initial.encodePayload())
        let connIncrement = Self.connectionReceiveTargetWindow - 65_535
        if connIncrement > 0 {
            writer.writeWindowUpdate(.connection, increment: connIncrement)
        }
    }

    /// Hands queued outbound octets to the transport driver.
    public mutating func outboundBytes() -> [UInt8] {
        writer.drain()
    }

    /// Opens a new client stream and queues its `HEADERS` (plus optional initial `body` and `END_STREAM`).
    public mutating func sendRequest(
        _ request: HTTPRequest,
        body: [UInt8] = [],
        endStream: Bool = true
    ) throws(HTTP2Error) -> HTTP2StreamID {
        guard canOpenStream else {
            throw .connection(.refusedStream, "connection cannot accept another HTTP/2 stream")
        }
        let streamID = HTTP2StreamID(nextStreamID)
        nextStreamID = nextStreamID &+ 2

        let fields = Self.encodeRequestFields(request)
        let block = hpackEncoder.encode(fields)
        let sendEndWithHeaders = endStream && body.isEmpty
        writeHeaderBlock(streamID: streamID, block: block, endStream: sendEndWithHeaders)

        var stream = OutboundStream(
            pendingData: body,
            pendingOffset: 0,
            endStreamQueued: endStream && !sendEndWithHeaders,
            localClosed: sendEndWithHeaders,
            sendWindow: HTTP2FlowControlWindow(initialSize: peerSettings.initialWindowSize)
        )
        if !body.isEmpty || stream.endStreamQueued {
            flushStreamData(streamID: streamID, stream: &stream)
        }
        streams[streamID] = stream
        streamOrder.append(streamID)
        return streamID
    }

    /// Appends a streamed upload chunk (and optional `END_STREAM`) to an open client stream.
    public mutating func sendData(
        streamID: HTTP2StreamID,
        bytes: [UInt8],
        endStream: Bool = false
    ) throws(HTTP2Error) {
        guard var stream = streams[streamID], !stream.localClosed else {
            throw .stream(streamID, .streamClosed, "cannot send DATA on closed stream")
        }
        if !bytes.isEmpty {
            stream.pendingData.append(contentsOf: bytes)
        }
        if endStream { stream.endStreamQueued = true }
        flushStreamData(streamID: streamID, stream: &stream)
        streams[streamID] = stream
    }

    /// Queues an RFC 9218 §7.1 `PRIORITY_UPDATE` frame (type `0x10`) on stream 0 to dynamically
    /// reprioritize `streamID`.
    public mutating func sendPriorityUpdate(
        streamID: HTTP2StreamID,
        priority: HTTPPriority
    ) {
        var payload: [UInt8] = []
        let raw = streamID.rawValue & 0x7FFF_FFFF
        payload.append(UInt8((raw >> 24) & 0xFF))
        payload.append(UInt8((raw >> 16) & 0xFF))
        payload.append(UInt8((raw >> 8) & 0xFF))
        payload.append(UInt8(raw & 0xFF))
        payload.append(contentsOf: priority.fieldValue.utf8)
        writer.writeFrame(.priorityUpdate, flags: [], streamID: .connection, payload: payload)
    }

    /// Sends `RST_STREAM(CANCEL)` and removes `streamID` from local tracking (RFC 9113 §6.4).
    public mutating func cancelStream(_ streamID: HTTP2StreamID, code: HTTP2ErrorCode = .cancel) {
        guard streams.removeValue(forKey: streamID) != nil else { return }
        streamOrder.removeAll { $0 == streamID }
        writer.writeRstStream(streamID, code: code)
    }

    /// Sends a graceful client `GOAWAY` (NO_ERROR) and prevents opening new streams.
    public mutating func beginShutdown() {
        guard !closed else { return }
        closed = true
        writer.writeGoAway(lastStreamID: .connection, code: .noError)
    }

    /// Feeds inbound octets from the server and returns high-level response events.
    public mutating func receive(_ bytes: some Collection<UInt8>) throws(HTTP2Error) -> [Event] {
        guard !bytes.isEmpty else { return [] }
        inboundBuffer.append(contentsOf: bytes)
        var events: [Event] = []

        let startOffset = inboundOffset
        var frames: [HTTP2FrameDecoder.Frame] = []
        let remainingAfter: Int =
            try inboundBuffer.withUnsafeBytes { raw -> Result<Int, HTTP2Error> in
                Result { () throws(HTTP2Error) in
                    var reader = unsafe ByteReader(raw, startingAt: startOffset)
                    while let frame = try decoder.nextFrame(&reader) {
                        frames.append(frame)
                    }
                    return reader.remaining
                }
            }
            .get()
        for frame in frames {
            try processFrame(frame, into: &events)
        }
        inboundOffset = inboundBuffer.count - remainingAfter
        if inboundOffset == inboundBuffer.count {
            inboundBuffer.removeAll(keepingCapacity: true)
            inboundOffset = 0
        }
        else if inboundOffset > 65_536 {
            inboundBuffer.removeFirst(inboundOffset)
            inboundOffset = 0
        }
        return events
    }

    // MARK: - Frame dispatch

    private mutating func processFrame(
        _ frame: HTTP2FrameDecoder.Frame,
        into events: inout [Event]
    ) throws(HTTP2Error) {
        let header = frame.header
        if headerAccumulator.isExpectingContinuation {
            guard header.type == .continuation, header.streamID == headerAccumulator.expectedStream
            else {
                throw .connection(.protocolError, "expected CONTINUATION frame on stream")
            }
        }
        if !sawServerSettings {
            guard header.type == .settings, !header.flags.contains(.ack),
                header.streamID == .connection
            else {
                throw .connection(.protocolError, "first server frame must be non-ACK SETTINGS")
            }
            sawServerSettings = true
        }

        switch header.type {
            case .settings:
                try handleSettings(header: header, payload: frame.payload)
            case .headers:
                try handleHeaders(header: header, payload: frame.payload, into: &events)
            case .continuation:
                try handleContinuation(header: header, payload: frame.payload, into: &events)
            case .data:
                try handleData(header: header, payload: frame.payload, into: &events)
            case .windowUpdate:
                try handleWindowUpdate(header: header, payload: frame.payload)
            case .ping:
                try handlePing(header: header, payload: frame.payload)
            case .rstStream:
                try handleRstStream(header: header, payload: frame.payload, into: &events)
            case .goAway:
                try handleGoAway(header: header, payload: frame.payload, into: &events)
            case .pushPromise:
                throw .connection(
                    .protocolError, "PUSH_PROMISE received despite SETTINGS_ENABLE_PUSH=0")
            case .priority:
                break
            default:
                break
        }
    }

    private mutating func handleSettings(
        header: HTTP2FrameHeader, payload: [UInt8]
    ) throws(HTTP2Error) {
        guard header.streamID == .connection else {
            throw .connection(.protocolError, "SETTINGS on non-zero stream")
        }
        if header.flags.contains(.ack) {
            guard payload.isEmpty else {
                throw .connection(.frameSizeError, "SETTINGS ACK with non-empty payload")
            }
            return
        }
        let previousInitialWindow = peerSettings.initialWindowSize
        try payload.withUnsafeBytes { raw -> Result<Void, HTTP2Error> in
            Result { () throws(HTTP2Error) in try peerSettings.apply(unsafe raw.bytes) }
        }
        .get()
        let windowDelta = peerSettings.initialWindowSize - previousInitialWindow
        if windowDelta != 0 {
            for id in streamOrder {
                guard var stream = streams[id] else { continue }
                if stream.sendWindow.shiftInitial(by: windowDelta) == .overflow {
                    throw .connection(
                        .flowControlError, "SETTINGS_INITIAL_WINDOW_SIZE overflowed stream window")
                }
                streams[id] = stream
            }
        }
        // Note: do NOT reset `hpackEncoder` after streams have already been encoded (would desync HPACK dynamic table with peer!).
        writer.writeFrame(.settings, flags: .ack)
        flushAllStreams()
    }

    private mutating func handleHeaders(
        header: HTTP2FrameHeader,
        payload: [UInt8],
        into events: inout [Event]
    ) throws(HTTP2Error) {
        guard header.streamID != .connection else {
            throw .connection(.protocolError, "HEADERS on stream 0")
        }
        let fragment = try HTTP2HeadersFrame.fieldBlockFragment(payload, flags: header.flags)
        let outcome = try headerAccumulator.begin(
            streamID: header.streamID,
            fragment: fragment,
            endHeaders: header.flags.contains(.endHeaders)
        )
        if case .complete(let streamID, let block) = outcome {
            try finishHeaderBlock(
                streamID: streamID,
                block: block,
                endStream: header.flags.contains(.endStream),
                into: &events
            )
        }
        else if header.flags.contains(.endStream), var stream = streams[header.streamID] {
            stream.remoteClosed = true
            streams[header.streamID] = stream
        }
    }

    private mutating func handleContinuation(
        header: HTTP2FrameHeader,
        payload: [UInt8],
        into events: inout [Event]
    ) throws(HTTP2Error) {
        let outcome = try headerAccumulator.append(
            streamID: header.streamID,
            fragment: payload,
            endHeaders: header.flags.contains(.endHeaders)
        )
        if case .complete(let streamID, let block) = outcome {
            let endStream = streams[streamID]?.remoteClosed ?? false
            try finishHeaderBlock(
                streamID: streamID, block: block, endStream: endStream, into: &events)
        }
    }

    private mutating func finishHeaderBlock(
        streamID: HTTP2StreamID,
        block: [UInt8],
        endStream: Bool,
        into events: inout [Event]
    ) throws(HTTP2Error) {
        let decoded: [HPACKField]
        do {
            decoded =
                try block.withUnsafeBytes { raw -> Result<[HPACKField], HPACKError> in
                    Result { () throws(HPACKError) in try hpackDecoder.decode(unsafe raw.bytes) }
                }
                .get()
        }
        catch {
            throw .connection(.compressionError, "HPACK decode failed: \(error)")
        }
        guard var stream = streams[streamID] else { return }

        if stream.receivedFinalHeaders {
            // Trailing headers (RFC 9113 §8.1): must carry END_STREAM and no pseudo-headers
            var trailers = HTTPFields()
            for field in decoded {
                guard !field.name.hasPrefix(":") else {
                    throw .stream(streamID, .protocolError, "pseudo-header in trailers")
                }
                if let f = HTTPField(name: field.name, value: field.value) {
                    trailers.append(f)
                }
            }
            events.append(.responseTrailers(streamID: streamID, headers: trailers))
        }
        else {
            var statusCode: Int?
            var sawRegular = false
            var headers = HTTPFields()
            for field in decoded {
                if field.name.hasPrefix(":") {
                    guard !sawRegular, field.name == ":status", statusCode == nil,
                        field.value.count == 3, let code = Int(field.value),
                        (100 ... 599).contains(code)
                    else {
                        throw .stream(
                            streamID, .protocolError, "invalid response pseudo-header \(field.name)"
                        )
                    }
                    statusCode = code
                }
                else {
                    sawRegular = true
                    if let f = HTTPField(name: field.name, value: field.value) {
                        headers.append(f)
                    }
                }
            }
            guard let code = statusCode else {
                throw .stream(streamID, .protocolError, "missing :status pseudo-header")
            }
            guard let status = HTTPStatus(code: code) else {
                throw .stream(streamID, .protocolError, "invalid status code \(code)")
            }
            if code < 200 {
                events.append(.informational(streamID: streamID, status: status, headers: headers))
            }
            else {
                stream.receivedFinalHeaders = true
                events.append(.responseHead(streamID: streamID, status: status, headers: headers))
            }
        }

        if endStream {
            stream.remoteClosed = true
            events.append(.responseEnd(streamID: streamID))
            if stream.localClosed {
                streams.removeValue(forKey: streamID)
                streamOrder.removeAll { $0 == streamID }
            }
            else {
                streams[streamID] = stream
            }
        }
        else {
            streams[streamID] = stream
        }
    }

    private mutating func handleData(
        header: HTTP2FrameHeader,
        payload: [UInt8],
        into events: inout [Event]
    ) throws(HTTP2Error) {
        guard header.streamID != .connection else {
            throw .connection(.protocolError, "DATA on stream 0")
        }
        let wireLen = payload.count
        if wireLen > 0 {
            connectionReceiveUnacked += wireLen
            if connectionReceiveUnacked >= Self.connectionReceiveTargetWindow / 2 {
                writer.writeWindowUpdate(.connection, increment: connectionReceiveUnacked)
                connectionReceiveUnacked = 0
            }
        }
        var start = 0
        var end = payload.count
        if header.flags.contains(.padded) {
            guard let padLen = payload.first else {
                throw .connection(.protocolError, "PADDED DATA missing pad length")
            }
            start = 1
            end -= Int(padLen)
            guard end >= start else {
                throw .connection(.protocolError, "DATA padding exceeds payload")
            }
        }
        guard var stream = streams[header.streamID] else { return }
        if end > start {
            events.append(
                .responseData(streamID: header.streamID, bytes: Array(payload[start ..< end])))
        }
        if wireLen > 0, !header.flags.contains(.endStream) {
            stream.receiveUnacked += wireLen
            if stream.receiveUnacked >= Self.streamReceiveTargetWindow / 2 {
                writer.writeWindowUpdate(header.streamID, increment: stream.receiveUnacked)
                stream.receiveUnacked = 0
            }
        }
        if header.flags.contains(.endStream) {
            stream.remoteClosed = true
            events.append(.responseEnd(streamID: header.streamID))
            if stream.localClosed {
                streams.removeValue(forKey: header.streamID)
                streamOrder.removeAll { $0 == header.streamID }
            }
            else {
                streams[header.streamID] = stream
            }
        }
        else {
            streams[header.streamID] = stream
        }
    }

    private mutating func handleWindowUpdate(
        header: HTTP2FrameHeader, payload: [UInt8]
    ) throws(HTTP2Error) {
        guard payload.count == 4 else {
            throw .connection(.frameSizeError, "WINDOW_UPDATE payload must be 4 octets")
        }
        let increment = Int(
            ((UInt32(payload[0]) << 24) | (UInt32(payload[1]) << 16) | (UInt32(payload[2]) << 8)
                | UInt32(payload[3]))
                & 0x7FFF_FFFF
        )
        if header.streamID == .connection {
            switch connectionSendWindow.increase(by: increment) {
                case .applied: flushAllStreams()
                case .zeroIncrement:
                    throw .connection(.protocolError, "connection WINDOW_UPDATE increment 0")
                case .overflow:
                    throw .connection(.flowControlError, "connection send window overflow")
            }
        }
        else if var stream = streams[header.streamID] {
            switch stream.sendWindow.increase(by: increment) {
                case .applied:
                    flushStreamData(streamID: header.streamID, stream: &stream)
                    streams[header.streamID] = stream
                case .zeroIncrement:
                    writer.writeRstStream(header.streamID, code: .protocolError)
                case .overflow:
                    writer.writeRstStream(header.streamID, code: .flowControlError)
            }
        }
    }

    private mutating func handlePing(header: HTTP2FrameHeader, payload: [UInt8]) throws(HTTP2Error)
    {
        guard header.streamID == .connection, payload.count == 8 else {
            throw .connection(.frameSizeError, "PING must be 8 octets on stream 0")
        }
        if !header.flags.contains(.ack) {
            payload.withUnsafeBytes { raw in writer.writePingAck(unsafe raw.bytes) }
        }
    }

    private mutating func handleRstStream(
        header: HTTP2FrameHeader,
        payload: [UInt8],
        into events: inout [Event]
    ) throws(HTTP2Error) {
        guard header.streamID != .connection, payload.count == 4 else {
            throw .connection(.frameSizeError, "RST_STREAM must be 4 octets on a non-zero stream")
        }
        let rawCode =
            (UInt32(payload[0]) << 24) | (UInt32(payload[1]) << 16) | (UInt32(payload[2]) << 8)
            | UInt32(payload[3])
        let code = HTTP2ErrorCode(rawValue: rawCode) ?? .internalError
        streams.removeValue(forKey: header.streamID)
        streamOrder.removeAll { $0 == header.streamID }
        events.append(.streamReset(streamID: header.streamID, code: code))
    }

    private mutating func handleGoAway(
        header: HTTP2FrameHeader,
        payload: [UInt8],
        into events: inout [Event]
    ) throws(HTTP2Error) {
        guard header.streamID == .connection, payload.count >= 8 else {
            throw .connection(.frameSizeError, "GOAWAY must be >= 8 octets on stream 0")
        }
        let rawID =
            ((UInt32(payload[0]) << 24) | (UInt32(payload[1]) << 16) | (UInt32(payload[2]) << 8)
                | UInt32(payload[3]))
            & 0x7FFF_FFFF
        let rawCode =
            (UInt32(payload[4]) << 24) | (UInt32(payload[5]) << 16) | (UInt32(payload[6]) << 8)
            | UInt32(payload[7])
        let lastID = HTTP2StreamID(rawID)
        let code = HTTP2ErrorCode(rawValue: rawCode) ?? .internalError
        receivedGoAway = true
        events.append(.goAway(lastStreamID: lastID, code: code))
    }

    // MARK: - Outbound encoding & flow control

    private static func encodeRequestFields(_ request: HTTPRequest) -> [HPACKField] {
        var fields: [HPACKField] = [
            HPACKField(name: ":method", value: request.method.rawValue),
            HPACKField(name: ":scheme", value: request.scheme ?? "https"),
            HPACKField(name: ":path", value: request.path.isEmpty ? "/" : request.path)
        ]
        if let authority = request.authority ?? request.effectiveAuthority {
            fields.append(HPACKField(name: ":authority", value: authority))
        }
        for field in request.headerFields {
            let lower = field.name.canonicalName
            // RFC 9113 §8.2.2 forbids connection-specific headers and `host` (replaced by `:authority`)
            if lower == "connection" || lower == "keep-alive" || lower == "proxy-connection"
                || lower == "transfer-encoding" || lower == "upgrade" || lower == "host"
            {
                continue
            }
            fields.append(HPACKField(name: lower, value: field.value))
        }
        return fields
    }

    private mutating func writeHeaderBlock(streamID: HTTP2StreamID, block: [UInt8], endStream: Bool)
    {
        let maxSize = max(16_384, peerSettings.maxFrameSize)
        if block.count <= maxSize {
            var flags: HTTP2FrameFlags = [.endHeaders]
            if endStream { flags.insert(.endStream) }
            writer.writeFrame(.headers, flags: flags, streamID: streamID, payload: block)
            return
        }
        var offset = 0
        var first = true
        while offset < block.count {
            let end = min(offset + maxSize, block.count)
            let last = end == block.count
            var flags: HTTP2FrameFlags = last ? [.endHeaders] : []
            if first, endStream { flags.insert(.endStream) }
            writer.writeFrame(
                first ? .headers : .continuation,
                flags: flags,
                streamID: streamID,
                payload: Array(block[offset ..< end])
            )
            first = false
            offset = end
        }
    }

    private mutating func flushAllStreams() {
        for id in streamOrder {
            guard var stream = streams[id] else { continue }
            flushStreamData(streamID: id, stream: &stream)
            if stream.localClosed && stream.remoteClosed {
                streams.removeValue(forKey: id)
            }
            else {
                streams[id] = stream
            }
        }
        streamOrder.removeAll { streams[$0] == nil }
    }

    private mutating func flushStreamData(streamID: HTTP2StreamID, stream: inout OutboundStream) {
        let maxFrame = max(16_384, peerSettings.maxFrameSize)
        while stream.hasPendingData {
            let remaining = stream.pendingData.count - stream.pendingOffset
            let budget = min(
                remaining,
                min(maxFrame, min(connectionSendWindow.available, stream.sendWindow.available)))
            guard budget > 0 else { return }
            _ = connectionSendWindow.reserve(budget)
            _ = stream.sendWindow.reserve(budget)
            let end = stream.pendingOffset + budget
            let isFinal = end == stream.pendingData.count && stream.endStreamQueued
            writer.writeData(
                streamID: streamID,
                endStream: isFinal,
                stream.pendingData[stream.pendingOffset ..< end]
            )
            stream.pendingOffset = end
            if isFinal {
                stream.endStreamQueued = false
                stream.localClosed = true
            }
        }
        if !stream.hasPendingData {
            stream.pendingData.removeAll(keepingCapacity: false)
            stream.pendingOffset = 0
            if stream.endStreamQueued && !stream.localClosed {
                writer.writeData(streamID: streamID, endStream: true, [][...])
                stream.endStreamQueued = false
                stream.localClosed = true
            }
        }
    }
}
