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
internal import HTTPConcurrency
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

    struct OutboundStream {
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

    var inboundBuffer: [UInt8] = []
    var inboundOffset: Int = 0
    var writer = HTTP2FrameWriter()
    var decoder: HTTP2FrameDecoder
    var hpackEncoder: HPACKEncoder
    var hpackDecoder: HPACKDecoder
    var headerAccumulator: HTTP2HeaderBlockAccumulator
    var localSettings: HTTP2Settings
    var peerSettings = HTTP2Settings()
    var nextStreamID: UInt32 = 1
    var streams: [HTTP2StreamID: OutboundStream] = [:]
    var streamOrder: [HTTP2StreamID] = []
    var connectionSendWindow = HTTP2FlowControlWindow(initialSize: 65_535)
    var connectionReceiveUnacked: Int = 0
    var sawServerSettings: Bool = false
    var receivedGoAway: Bool = false
    var closed: Bool = false
    let maxControlFramesPerInterval: Int
    var controlFrameBudget: Int = 0
    var budgetWindow: RollingWindow

    static let connectionReceiveTargetWindow = 8 * 1_024 * 1_024
    static let streamReceiveTargetWindow = 4 * 1_024 * 1_024
    static let maxClientStreamID: UInt32 = 0x7FFF_FFFF

    /// Maximum concurrent streams the server currently permits (defaults conservatively to 100 until peer SETTINGS
    /// arrives).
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
    /// initial `SETTINGS` (`ENABLE_PUSH = 0`, 4 MiB stream window, 64 KiB max frame size), and
    /// connection `WINDOW_UPDATE` (8 MiB).
    public init(limits: HTTPLimits = .default) {
        var initial = HTTP2Settings()
        initial.enablePush = false
        initial.initialWindowSize = Self.streamReceiveTargetWindow
        initial.maxFrameSize = 65_536
        self.localSettings = initial
        self.maxControlFramesPerInterval = limits.maxControlFramesPerInterval
        self.budgetWindow = RollingWindow(
            start: LiveMonotonicClock.now(),
            interval: limits.streamResetInterval.monotonicNanoseconds
        )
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
        guard streams.removeValue(forKey: streamID) != nil else {
            return
        }
        streamOrder.removeAll { $0 == streamID }
        writer.writeRstStream(streamID, code: code)
    }

    /// Sends a graceful client `GOAWAY` (NO_ERROR) and prevents opening new streams.
    public mutating func beginShutdown() {
        guard !closed else {
            return
        }
        closed = true
        writer.writeGoAway(lastStreamID: .connection, code: .noError)
    }

    /// Feeds inbound octets from the server and returns high-level response events.
    public mutating func receive(_ bytes: some Collection<UInt8>) throws(HTTP2Error) -> [Event] {
        guard !bytes.isEmpty else {
            return []
        }
        var events: [Event] = []

        // Fast path: when no partial frame is queued and the caller handed us an Array or
        // ArraySlice, slice frames directly out of it without copying into `inboundBuffer`.
        if inboundBuffer.isEmpty, let direct = bytes as? [UInt8] {
            try decodeAndProcess(direct[...], into: &events)
            return events
        }
        if inboundBuffer.isEmpty, let direct = bytes as? ArraySlice<UInt8> {
            try decodeAndProcess(direct, into: &events)
            return events
        }

        inboundBuffer.append(contentsOf: bytes)
        // Swap storage out while processing so `ArraySlice` borrows without COW copies.
        var scratch: [UInt8] = []
        swap(&scratch, &inboundBuffer)
        let startOffset = inboundOffset
        var spans: [(header: HTTP2FrameHeader, payload: Range<Int>)] = []
        let remainingAfter: Int
        do {
            remainingAfter =
                try scratch.withUnsafeBytes { raw -> Result<Int, HTTP2Error> in
                    Result { () throws(HTTP2Error) in
                        var reader = unsafe ByteReader(raw, startingAt: startOffset)
                        while let framing = try decoder.nextFrameRange(&reader) {
                            spans.append(framing)
                        }
                        return reader.remaining
                    }
                }
                .get()
            for span in spans {
                try processFrame(
                    header: span.header,
                    payload: scratch[span.payload],
                    into: &events
                )
            }
        }
        catch {
            swap(&scratch, &inboundBuffer)
            throw error
        }
        swap(&scratch, &inboundBuffer)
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

    /// Decodes complete frames directly from `slice`, stashing only a trailing partial frame.
    private mutating func decodeAndProcess(
        _ slice: ArraySlice<UInt8>,
        into events: inout [Event]
    ) throws(HTTP2Error) {
        var spans: [(header: HTTP2FrameHeader, payload: Range<Int>)] = []
        let remainingAfter: Int =
            try slice.withUnsafeBytes { raw -> Result<Int, HTTP2Error> in
                Result { () throws(HTTP2Error) in
                    var reader = unsafe ByteReader(raw, startingAt: 0)
                    while let framing = try decoder.nextFrameRange(&reader) {
                        spans.append(framing)
                    }
                    return reader.remaining
                }
            }
            .get()
        let base = slice.startIndex
        for span in spans {
            let range = (base + span.payload.lowerBound) ..< (base + span.payload.upperBound)
            try processFrame(
                header: span.header,
                payload: slice[range],
                into: &events
            )
        }
        if remainingAfter > 0 {
            let tailStart = slice.endIndex - remainingAfter
            inboundBuffer.append(contentsOf: slice[tailStart...])
        }
    }

    // MARK: - Frame dispatch
}
