//
//  HTTP2Connection.swift
//  HTTP2
//
//  RFC 9113 — the sans-I/O server connection engine. It is a pure state machine: `receive` is fed
//  inbound octets and returns high-level events (a complete request), while queued outbound octets
//  (the server preface, SETTINGS ACKs, PING ACKs, and responses) are drained with `outboundBytes`.
//  No sockets, no concurrency — the transport driver owns one instance per connection and pumps it.
//
//  Flow: the server queues its SETTINGS immediately (§3.4); the client preface (§3.4) is matched,
//  then its first SETTINGS frame is required (§6.5); thereafter frames are dispatched per type, with
//  HEADERS/CONTINUATION assembled (§6.10), HPACK-decoded (§4.3), mapped to an HTTPRequest (§8.3), and
//  the stream advanced through its state machine (§5.1).
//

internal import HPACK
public import HTTPConcurrency
public import HTTPCore

internal import struct AemiKernel.RingQueue

/// A sans-I/O HTTP/2 server connection (RFC 9113): feed it octets, drain octets, collect events.
public struct HTTP2Connection {
    /// A high-level event surfaced to the connection driver.
    public enum Event: Sendable, Equatable {
        /// A complete request arrived on a stream (all HEADERS and body received).
        ///
        /// The buffered default — surfaced for every route that does not opt into request streaming.
        case request(streamID: HTTP2StreamID, request: HTTPRequest, body: [UInt8])

        /// (Streaming routes only, Phase 1.4) the request head — HEADERS decoded — with its body to follow
        /// as ``requestBodyChunk`` then ``requestEnd``, rather than one buffered ``request``.
        case requestHead(streamID: HTTP2StreamID, request: HTTPRequest)

        /// (Streaming routes only) a decoded request-body DATA chunk for a stream whose head already
        /// surfaced as ``requestHead`` — delivered as it arrives, not buffered.
        case requestBodyChunk(streamID: HTTP2StreamID, bytes: [UInt8])

        /// (Streaming routes only) the request body ended — END_STREAM reached, content-length validated —
        /// for a stream whose head surfaced as ``requestHead``.
        case requestEnd(streamID: HTTP2StreamID)

        /// An Extended CONNECT opened a tunnel on a stream (RFC 8441 §4) — `protocol` names it (e.g.
        /// `"websocket"`, RFC 9220). The driver accepts with ``acceptTunnel(_:)`` or resets the stream.
        case extendedConnect(streamID: HTTP2StreamID, request: HTTPRequest, protocol: String)

        /// Opaque bytes arrived on a tunnel stream's DATA frames (RFC 8441 §5).
        case tunnelData(streamID: HTTP2StreamID, bytes: [UInt8])

        /// The peer ended a tunnel stream with END_STREAM (RFC 8441 §5).
        case tunnelClosed(streamID: HTTP2StreamID)

        /// The peer reset a stream with the given code (RFC 9113 §6.4).
        case streamReset(streamID: HTTP2StreamID, code: HTTP2ErrorCode)
    }

    private enum Phase: Equatable {
        case awaitingPreface
        case awaitingSettings
        case active
    }

    struct StreamRecord {
        var stream: HTTP2Stream
        var request: HTTPRequest
        var body: [UInt8]
        /// The stream's send window — DATA octets the peer will accept on this stream (RFC 9113
        /// §6.9.2), seeded from the peer's `SETTINGS_INITIAL_WINDOW_SIZE`.
        var sendWindow: HTTP2FlowControlWindow
        /// The stream's receive window — DATA octets we will still accept on this stream before the
        /// peer must wait for a WINDOW_UPDATE (RFC 9113 §6.9), seeded from the window we advertised.
        var receiveWindow: Int
        /// Octets received on this stream since we last replenished its window with a WINDOW_UPDATE.
        var receiveConsumed = 0
        /// Octets debited from this stream's receive window that have **not** yet been credited back.
        ///
        /// Zero on a buffered stream (it credits at arrival). On a consumption-gated stream — a tunnel
        /// or a streaming route — it is the unconsumed application bytes this stream is holding, and it
        /// must be returned to the *connection* window when the stream retires (RFC 9113 §6.9.1).
        var receiveOutstanding = 0
        /// Response body queued for sending, the offset already flushed, and whether the final frame
        /// carries END_STREAM.
        ///
        /// DATA past the send window waits here until a WINDOW_UPDATE opens it.
        var pending: [UInt8] = []
        var pendingOffset = 0
        var pendingEndStream = false
        /// Whether this stream is an Extended CONNECT tunnel (RFC 8441 §5): its DATA carries opaque
        /// tunnel bytes (for example, WebSocket frames) rather than an HTTP request/response body.
        var isTunnel = false
        /// The stream's RFC 9218 §4 urgency (0 = most urgent … 7 = least; default 3), cached from the
        /// request's `Priority` field at creation so the send-side flusher can release a congested
        /// connection's higher-priority DATA first (see `flushAll`, HTTP2Connection+FlowControl).
        var urgency = HTTPPriority.defaultUrgency
        /// The matched route's request-body cap (Phase 1.2), resolved at HEADERS time; `Int.max` when no
        /// route-specific limit applies.
        ///
        /// Enforced in `receiveData` before buffering (RFC 9110 §15.5.14).
        var effectiveBodyLimit = Int.max
        /// (Phase 1.4) whether the matched route consumes its body as a stream, resolved at HEADERS time.
        ///
        /// When set, the engine surfaces `requestHead` / `requestBodyChunk` / `requestEnd` and does not
        /// buffer the body toward a single `request`.
        var isStreaming = false
        /// Total request-body octets received, for the Phase 1.2 per-route cap — tracked separately from
        /// `body` because a streaming stream delivers and drops each chunk instead of buffering.
        var bodyReceivedTotal = 0
    }

    private var phase = Phase.awaitingPreface
    /// The rolling inbound buffer, and the read cursor into it (audit CR-F18).
    ///
    /// Octets are consumed by ADVANCING `inboundStart`, not by `removeFirst` — a frame-sized memmove
    /// of the tail on every drain — and the dead prefix is reclaimed only when the buffer empties or
    /// the prefix passes ``inboundCompactionThreshold``. That is the same rolling-buffer idiom the
    /// HTTP/1 reader uses for keep-alive (`HTTPServer+RequestReader.reclaim`).
    ///
    /// Internal rather than private so `HTTP2InboundBufferTests` can assert the reclaim invariant on
    /// them: `removeFirst` bounded the retained octets and capacity for free, and a cursor that never
    /// compacts is a leak, so the bound has to be tested rather than assumed.
    var inbound: [UInt8] = []
    var inboundStart = 0
    var writer = HTTP2FrameWriter()
    private var decoder: HPACKDecoder
    var encoder: HPACKEncoder
    var accumulator: HTTP2HeaderBlockAccumulator
    /// The open streams, keyed by id, with an O(1) running buffered-body total for the connection-wide
    /// body budget (see ``HTTP2StreamTable`` / `receiveData`, RFC 9113 §6.9).
    var streams = HTTP2StreamTable()
    /// The connection-level send window — total DATA octets the peer will currently accept across all
    /// streams (RFC 9113 §6.9.1).
    ///
    /// Replenished by a stream-0 WINDOW_UPDATE.
    var connectionSendWindow = HTTP2FlowControlWindow()
    /// The connection-level receive window — DATA octets we still accept across all streams before a
    /// replenishing stream-0 WINDOW_UPDATE (RFC 9113 §6.9.1).
    ///
    /// Its initial value is fixed at 65,535 by the protocol and is not changed by SETTINGS.
    var connectionReceiveWindow = 65_535
    /// Octets received since we last replenished the connection window with a WINDOW_UPDATE.
    var connectionReceiveConsumed = 0
    /// Octets debited from the connection receive window that have not yet been credited back.
    ///
    /// The sum of every live stream's `receiveOutstanding`, and so the connection's total unconsumed
    /// application bytes — bounded by ``HTTPLimits/connectionReceiveWindow`` because the peer cannot
    /// send past a window it has not been given back (ADR 0006).
    var connectionReceiveOutstanding = 0
    var pendingHeadersEndStream = false
    /// The deprecated priority-section stream dependency of the open HEADERS block, if any (RFC 9113
    /// §5.3.2) — captured when the HEADERS frame arrives, checked after the block decodes so a
    /// self-dependency is rejected as a stream error without desyncing the HPACK table (§5.3.1).
    var pendingHeadersDependency: HTTP2StreamID?
    var lastPeerStreamID = HTTP2StreamID(0)
    /// How each recently-closed client stream id reached the closed state — a bounded FIFO (§5.1).
    ///
    /// A late DATA on any closed id is a survivable STREAM_CLOSED *stream* error; a HEADERS reusing an
    /// id closed by END_STREAM is a *connection* error STREAM_CLOSED (the id cannot reopen, RFC 9113
    /// §5.1), while one on an id closed by RST_STREAM stays a stream error (audit F1). A never-opened /
    /// unexpected id is a connection PROTOCOL_ERROR (§5.1.1). Bounded by the concurrency cap.
    enum StreamCloseReason: Sendable {
        /// Closed by END_STREAM on both sides — a HEADERS reuse is a connection error (§5.1).
        case endStream
        /// Closed by RST_STREAM (peer- or engine-sent) — a late frame is a survivable stream error (F1).
        case reset
    }

    private var closedStreams: [HTTP2StreamID: StreamCloseReason] = [:]
    private var closedStreamOrder = RingQueue<HTTP2StreamID>()
    // The abuse-budget state below is internal (not private) so the charge/decay helpers can live in
    // HTTP2Connection+AbuseBudget.swift.
    /// Rolling-window budget for stream resets (Rapid Reset / MadeYouReset, RFC 9113).
    var streamResetBudget: RollingRateBudget
    /// Monotonic clock and rolling-window start for the abuse budgets (Rapid-Reset / MadeYouReset
    /// rate limiting, RFC 9113).
    ///
    /// The budgets reset every `streamResetInterval`, so a cap is a *rate* over that interval, not a
    /// per-connection total — closing both the long-window bypass and the false positive against a
    /// legitimately long-lived connection.
    let now: MonotonicNowProvider
    /// The rolling window the reset + control-frame budgets decay over (`streamResetInterval`).
    var budgetWindow: RollingWindow
    /// Leaky-bucket budget for ACK-generating control frames (PING / SETTINGS).
    ///
    /// Each charges it and a completed request drains it; a flood with no useful work in between
    /// trips ENHANCE_YOUR_CALM (RFC 9113 §6.5 / §6.7).
    var controlFrameBudget = 0
    var remoteSettings = HTTP2Settings()
    private let frameDecoder: HTTP2FrameDecoder
    let localSettings: HTTP2Settings
    let limits: HTTPLimits
    /// The concurrent-stream cap advertised to and enforced against the peer (RFC 9113 §5.1.2).
    let maxConcurrentStreams: Int
    /// Decides one stream's ``RequestBodyPolicy`` from its head, at HEADERS time (Phase 1.2 / 1.4):
    /// the body ceiling to enforce before buffering (RFC 9110 §15.5.14) and whether the body is
    /// surfaced incrementally.
    ///
    /// One closure rather than the former separate limit/streaming pair, because both answers come
    /// from one route match and asking twice walked the routing table twice (audit CR-F19). The stream
    /// id is passed so the driver can file the match it just made against the stream that will need it
    /// again at dispatch, rather than resolving it a third time.
    ///
    /// Defaults to ``RequestBodyPolicy/unmatched`` — the global bound, buffered.
    let resolveRoute: @Sendable (HTTP2StreamID, HTTPRequest) -> RequestBodyPolicy

    /// Creates a connection that advertises `localSettings`, queuing the server SETTINGS preface (§3.4).
    ///
    /// `now` is the monotonic clock the Rapid-Reset / MadeYouReset rolling window is measured against;
    /// it defaults to the live clock and a test injects a controllable one.
    public init(
        localSettings: HTTP2Settings = HTTP2Settings(),
        limits: HTTPLimits = .default,
        resolveRoute: @escaping @Sendable (HTTP2StreamID, HTTPRequest) -> RequestBodyPolicy = {
            _, _ in .unmatched
        },
        now: @escaping MonotonicNowProvider = LiveMonotonicClock.now
    ) {
        // A server MUST NOT advertise ENABLE_PUSH with a non-zero value (RFC 9113 §6.5.2).
        var advertised = localSettings
        advertised.enablePush = false
        // Advertise + enforce a concurrent-stream cap (RFC 9113 §5.1.2); default to the limits knob.
        if advertised.maxConcurrentStreams == nil {
            advertised.maxConcurrentStreams = limits.maxConcurrentStreams
        }
        self.localSettings = advertised
        self.maxConcurrentStreams = advertised.maxConcurrentStreams ?? limits.maxConcurrentStreams
        self.limits = limits
        self.resolveRoute = resolveRoute
        self.decoder = HPACKDecoder(
            maxDynamicTableSize: advertised.headerTableSize,
            limits: limits
        )
        self.encoder = HPACKEncoder(maxDynamicTableSize: remoteSettings.headerTableSize)
        self.accumulator = HTTP2HeaderBlockAccumulator(
            maxContinuationFrames: limits.maxContinuationFrames,
            maxBlockSize: limits.maxHeaderListSize
        )
        self.frameDecoder = HTTP2FrameDecoder(maxFrameSize: advertised.maxFrameSize)
        self.now = now
        let startTime = now()
        let interval = limits.streamResetInterval.monotonicNanoseconds
        self.budgetWindow = RollingWindow(start: startTime, interval: interval)
        self.streamResetBudget = RollingRateBudget(
            limit: limits.maxStreamResetsPerInterval,
            interval: interval,
            start: startTime
        )
        writer.writeFrame(.settings, payload: advertised.encodePayload())
        // RFC 9113 §6.9.2: the CONNECTION receive window's initial value is fixed at 65,535 and
        // SETTINGS_INITIAL_WINDOW_SIZE does not apply to it — the only way to raise it is a stream-0
        // WINDOW_UPDATE, so send one for the delta as part of the preface. Without it the connection
        // window would be the binding constraint on every upload regardless of the configured knob.
        let delta = limits.connectionReceiveWindow - connectionReceiveWindow
        if delta > 0 {
            writer.writeWindowUpdate(.connection, increment: delta)
            connectionReceiveWindow += delta
        }
    }

    /// Retires `streamID`, returning its outstanding receive credit to the connection window.
    ///
    /// The single drop path for a stream record. Centralized because a stream can be dropped from five
    /// places (clean close, peer RST_STREAM, engine-emitted stream error, `abortResponse`, empty
    /// END_STREAM) and forgetting the credit return in any one of them silently shrinks the shared
    /// connection window for the rest of the connection's life (RFC 9113 §6.9.1).
    mutating func retireStream(_ streamID: HTTP2StreamID, reason: StreamCloseReason) {
        if var record = streams.removeValue(forKey: streamID) {
            retire(streamID, &record, reason: reason)
            return
        }
        markStreamClosed(streamID, reason: reason)
    }

    /// Retires a stream whose record the caller already holds (it was taken out of the table to be
    /// mutated in place), returning its outstanding receive credit to the connection window.
    mutating func retire(
        _ streamID: HTTP2StreamID,
        _ record: inout StreamRecord,
        reason: StreamCloseReason
    ) {
        creditConnectionReceiveWindow(by: record.receiveOutstanding)
        record.receiveOutstanding = 0
        streams[streamID] = nil
        markStreamClosed(streamID, reason: reason)
    }

    /// Drains the queued outbound octets (the server preface, ACKs, and responses).
    public mutating func outboundBytes() -> [UInt8] {
        writer.drain()
    }

    /// Feeds inbound octets and returns any events they complete (RFC 9113).
    ///
    /// Throws an ``HTTP2Error`` with connection scope on a fatal protocol violation; the driver then
    /// sends GOAWAY (already queued) and closes.
    public mutating func receive(_ bytes: some Collection<UInt8>) throws(HTTP2Error) -> [Event] {
        do {
            inbound.append(contentsOf: bytes)
            if phase == .awaitingPreface {
                guard try consumePreface() else {
                    return []
                }
            }
            var events: [Event] = []
            try drainFrames(into: &events)
            return events
        }
        catch {
            // A connection-scoped error is fatal: queue GOAWAY naming the last processed stream and
            // the cause (RFC 9113 §6.8) so the driver can flush it before closing.
            if error.isConnectionError {
                writer.writeGoAway(lastStreamID: lastPeerStreamID, code: error.code)
            }
            throw error
        }
    }

    // MARK: Preface

    private mutating func consumePreface() throws(HTTP2Error) -> Bool {
        let start = inboundStart  // read before the borrow, so nothing reads `self` inside it
        let result: Result<Bool, HTTP2Error> = inbound.withUnsafeBytes { raw in
            Result { () throws(HTTP2Error) in
                var reader = unsafe ByteReader(raw, startingAt: start)
                return try HTTP2ConnectionPreface.consume(&reader) == .matched
            }
        }
        guard try result.get() else {
            return false
        }
        inboundStart += HTTP2ConnectionPreface.client.count
        phase = .awaitingSettings
        return true
    }

    // MARK: Frame decoding

    /// The dead-prefix size past which the rolling buffer is compacted (one `maxFrameSize` default).
    ///
    /// Below it, advancing the cursor is O(1) and shifting would be a memmove per drain; above it the
    /// prefix is large enough that keeping it would let a busy connection's buffer grow without bound.
    /// The same threshold, for the same reason, as the HTTP/1 keep-alive reader.
    private static let inboundCompactionThreshold = 16_384

    /// Walks the buffered octets one frame at a time, processing each frame while its payload is still
    /// BORROWED from the buffer (audit CR-F18).
    ///
    /// The buffer is moved into a local for the walk. The handlers mutate the connection — they open
    /// streams, queue output, append events — while a `RawSpan` into the buffer is live, and Swift's
    /// exclusivity rules forbid that on a stored property. A local holds the sole reference (`inbound`
    /// is left empty by the swap, so no copy-on-write copy is made either), which separates the borrow
    /// from the mutation without separating them in time, and lets the payload stay where it landed.
    ///
    /// Consumed octets are handed back as a cursor, not shifted out. A frame that is still arriving
    /// leaves the cursor before it, so it is re-read from the same place once the rest lands.
    private mutating func drainFrames(into events: inout [Event]) throws(HTTP2Error) {
        var buffer: [UInt8] = []
        swap(&buffer, &inbound)
        let start = inboundStart
        let outcome: Result<Int, HTTP2Error> = buffer.withUnsafeBytes { raw in
            Result { () throws(HTTP2Error) in
                var reader = unsafe ByteReader(raw, startingAt: start)
                // An index-based `while` over the cursor, never a `for-in` over a span-derived
                // sequence: the shape every span-borrowing scan in the package uses (see
                // `MultipartParser`), so the debug-build allocation oracles are not charged for
                // `IndexingIterator.next()` (task #29 sweep).
                while let framing = try frameDecoder.nextFrameRange(&reader) {
                    try process(
                        BorrowedFrame(
                            header: framing.header,
                            payload: reader.slice(in: framing.payload)
                        ),
                        into: &events
                    )
                }
                return reader.position
            }
        }
        // Hand the storage back with a second swap, NOT `inbound = buffer`: an assignment would leave
        // `buffer` holding a live second reference for the rest of this scope, so the very next
        // `removeAll(keepingCapacity:)` would see a shared buffer and allocate a fresh one — paying
        // the copy-on-write tax on every receive and throwing away the capacity this idiom exists to
        // reuse. Measured: assignment cost one fresh ~wire-sized allocation per receive; the swap
        // costs none.
        swap(&inbound, &buffer)
        switch outcome {
            case .success(let consumed):
                inboundStart = consumed
                reclaimInbound()
            case .failure(let error):
                // Fatal for this connection: `receive` queues GOAWAY and the driver closes, so the
                // buffer is released rather than kept for a next chunk that will not come.
                inbound = []
                inboundStart = 0
                throw error
        }
    }

    /// Reclaims the consumed prefix of the rolling buffer once it is worth reclaiming.
    ///
    /// Fully drained — the common case, one chunk carrying whole frames — costs nothing: the buffer is
    /// emptied and its storage kept for the next chunk. Otherwise the prefix is only shifted out once
    /// it is large, so the steady state pays no memmove at all while a peer that always leaves a
    /// partial frame behind still cannot make the buffer grow.
    private mutating func reclaimInbound() {
        if inboundStart == inbound.count {
            inbound.removeAll(keepingCapacity: true)
            inboundStart = 0
            return
        }
        if inboundStart >= Self.inboundCompactionThreshold {
            inbound.removeFirst(inboundStart)
            inboundStart = 0
        }
    }

    // MARK: Frame dispatch

    private mutating func process(
        _ frame: BorrowedFrame<HTTP2FrameHeader>,
        into events: inout [Event]
    ) throws(HTTP2Error) {
        if phase == .awaitingSettings {
            guard frame.header.type == .settings else {
                throw .connection(.protocolError, "first frame after preface must be SETTINGS")
            }
            try applySettings(frame)
            phase = .active
            return
        }
        // While a header block is open, only CONTINUATION on that stream may arrive (§6.10).
        if accumulator.isExpectingContinuation, frame.header.type != .continuation {
            throw .connection(.protocolError, "expected CONTINUATION")
        }
        do {
            try dispatch(frame, into: &events)
        }
        catch {
            // A stream-scoped error resets just that stream and the connection continues (RFC 9113
            // §5.4.2); a connection-scoped error propagates to GOAWAY + close (§5.4.1).
            guard let streamID = error.streamID else { throw error }
            writer.writeRstStream(streamID, code: error.code)
            retireStream(streamID, reason: .reset)
            // A server-*emitted* RST_STREAM counts against the reset budget too — otherwise an attacker
            // provokes unbounded resets the client never sends, bypassing the Rapid-Reset defense:
            // MadeYouReset (CVE-2025-8671).
            try chargeStreamReset()
        }
    }

    private mutating func dispatch(
        _ frame: BorrowedFrame<HTTP2FrameHeader>,
        into events: inout [Event]
    ) throws(HTTP2Error) {
        switch frame.header.type {
            case .headers:
                try receiveHeaders(frame, into: &events)
            case .continuation:
                try receiveContinuation(frame, into: &events)
            case .data:
                try receiveData(frame, into: &events)
            case .settings:
                try applySettings(frame)
            case .ping:
                try receivePing(frame)
            case .rstStream:
                try receiveReset(frame, into: &events)
            case .windowUpdate:
                try receiveWindowUpdate(frame)
            case .priority:
                try receivePriority(frame)
            case .priorityUpdate:
                try receivePriorityUpdate(frame)
            case .goAway:
                try receiveGoAway(frame)
            case .pushPromise:
                throw .connection(
                    .protocolError,
                    "a client must not send PUSH_PROMISE (RFC 9113 §8.4)"
                )
            default:
                // Unknown frame types MUST be ignored (RFC 9113 §4.1), but charging them against
                // the control-frame budget prevents an unthrottled unknown-frame CPU flood
                // (CVE-2019-9518 / unknown-frame flood class).
                try chargeControlFrame()
        }
    }

    // MARK: Helpers

    /// Records `streamID` as recently closed with *how* it closed (bounded FIFO), so a later frame on
    /// it is scoped per RFC 9113 §5.1 (audit F1): a stream error for an RST-closed id or a late DATA, a
    /// connection error for a HEADERS reuse of an END_STREAM-closed id.
    mutating func markStreamClosed(_ streamID: HTTP2StreamID, reason: StreamCloseReason) {
        guard closedStreams[streamID] == nil else {
            return
        }
        closedStreams[streamID] = reason
        closedStreamOrder.append(streamID)
        if closedStreamOrder.count > maxConcurrentStreams {
            // O(1): the order is a ring, not an Array shifted on every close.
            closedStreams[closedStreamOrder.removeFirst()] = nil
        }
    }

    /// Whether `streamID` was recently closed (opened then gone), per RFC 9113 §5.1.
    func isRecentlyClosed(_ streamID: HTTP2StreamID) -> Bool { closedStreams[streamID] != nil }

    /// How `streamID` was closed, if it is in the recently-closed set (RFC 9113 §5.1).
    func closeReason(of streamID: HTTP2StreamID) -> StreamCloseReason? { closedStreams[streamID] }

    mutating func emitRequest(
        _ streamID: HTTP2StreamID, into events: inout [Event]
    )
        throws(HTTP2Error)
    {
        guard let record = streams[streamID] else {
            return
        }
        try validateContentLength(record, bodyCount: record.body.count)
        controlFrameBudget = max(0, controlFrameBudget - 1)  // useful work drains the flood budget
        events.append(.request(streamID: streamID, request: record.request, body: record.body))
        // The body now belongs to the dispatched event; drop the engine's copy so a half-closed stream
        // awaiting its response holds no duplicate and the connection body budget
        // (HTTP2Connection+FlowControl) counts only still-accumulating streams, not dispatched ones.
        streams[streamID]?.body = []
    }

    /// (Streaming routes, Phase 1.4) surfaces the request head — and, when HEADERS carried END_STREAM so
    /// there is no body, its end immediately (content-length 0 validated).
    mutating func emitRequestHead(
        _ streamID: HTTP2StreamID, endStream: Bool, into events: inout [Event]
    ) throws(HTTP2Error) {
        guard let record = streams[streamID] else {
            return
        }
        controlFrameBudget = max(0, controlFrameBudget - 1)  // useful work drains the flood budget
        events.append(.requestHead(streamID: streamID, request: record.request))
        if endStream {
            try emitRequestEnd(streamID, into: &events)
        }
    }

    /// (Streaming routes) ends the request body after the last DATA chunk, validating the declared
    /// content-length against the running total received (RFC 9113 §8.1.1).
    mutating func emitRequestEnd(
        _ streamID: HTTP2StreamID, into events: inout [Event]
    ) throws(HTTP2Error) {
        guard let record = streams[streamID] else {
            return
        }
        try validateContentLength(record, bodyCount: record.bodyReceivedTotal)
        events.append(.requestEnd(streamID: streamID))
    }

    /// A declared `content-length` must match the body received (`bodyCount` — the buffered body, or a
    /// streaming stream's running total); absent is fine, anything else is a malformed request (RFC 9113
    /// §8.1.1) and a stream error.
    private func validateContentLength(
        _ record: StreamRecord, bodyCount: Int
    ) throws(HTTP2Error) {
        switch record.request.headerFields.contentLength {
            case .absent:
                return
            case .invalid:
                throw .stream(record.stream.id, .protocolError, "invalid content-length")
            case .length(let declared):
                guard declared == bodyCount else {
                    throw .stream(
                        record.stream.id,
                        .protocolError,
                        "content-length does not match body"
                    )
                }
        }
    }

    mutating func decodeHeaderBlock(_ block: [UInt8]) throws(HTTP2Error) -> [HPACKField] {
        let decoded: Result<[HPACKField], HPACKError> = block.withUnsafeBytes { raw in
            Result { () throws(HPACKError) in try decoder.decode(unsafe raw.bytes) }
        }
        switch decoded {
            case .success(let fields):
                return fields
            case .failure:
                throw .connection(.compressionError, "HPACK decoding failed")
        }
    }
}
