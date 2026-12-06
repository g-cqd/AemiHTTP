//
//  HTTP3Connection.swift
//  HTTP3
//
//  RFC 9114 — the sans-I/O HTTP/3 server connection engine. It is a pure, per-stream state machine:
//  QUIC delivers bytes per stream (unlike HTTP/2's single demultiplexed octet stream), so the driver
//  feeds `receive(streamID:bytes:fin:)` and drains role-addressed `outbound()` actions. The engine
//  knows stream *semantics*; the transport owns stream *id allocation* — so outbound actions are
//  addressed by realized id or by role (the control + QPACK streams are queued at init, §3.2, before
//  QUIC has minted their ids; the driver resolves `.role` once it opens them).
//
//  This file holds the core: the public API, the connection state, init-time SETTINGS, the receive/
//  reset/outbound entry points, and error scoping. The control / QPACK / request stream handling lives
//  in HTTP3Connection+Streams.swift; response encoding in HTTP3Connection+Response.swift.
//

public import HTTPConcurrency
public import HTTPCore
internal import QPACK

/// A sans-I/O HTTP/3 server connection (RFC 9114): feed it per-stream octets, drain actions, collect
/// events.
public struct HTTP3Connection {
    /// A high-level event surfaced to the connection driver.
    public enum Event: Sendable, Equatable {
        /// A complete request arrived on a request stream (HEADERS and any DATA received, RFC 9114 §4).
        ///
        /// The buffered default — surfaced for every route that does not opt into request streaming.
        case request(streamID: QUICStreamID, request: HTTPRequest, body: [UInt8])
        /// (Streaming routes only, Phase 1.4) the request head — HEADERS decoded — with its body to follow
        /// as ``requestBodyChunk`` then ``requestEnd`` (RFC 9114 §4), rather than one buffered ``request``.
        case requestHead(streamID: QUICStreamID, request: HTTPRequest)
        /// (Streaming routes only) a decoded request-body DATA chunk, delivered as it arrives off the wire
        /// for a stream whose head already surfaced as ``requestHead`` — not buffered.
        case requestBodyChunk(streamID: QUICStreamID, bytes: [UInt8])
        /// (Streaming routes only) the request body ended — FIN reached, content-length validated — for a
        /// stream whose head surfaced as ``requestHead``.
        case requestEnd(streamID: QUICStreamID)
        /// An Extended CONNECT opened a tunnel on a request stream (RFC 9220 / RFC 8441 §4) — `protocol`
        /// names it (for example, `"websocket"`). The driver accepts with ``acceptTunnel(_:secWebSocketExtensions:)``
        /// or resets the stream. Surfaced as soon as the CONNECT HEADERS decode — it does not await FIN.
        case extendedConnect(streamID: QUICStreamID, request: HTTPRequest, protocol: String)
        /// Opaque bytes arrived on a tunnel stream's DATA frames (RFC 9220 / RFC 8441 §5).
        case tunnelData(streamID: QUICStreamID, bytes: [UInt8])
        /// The peer ended a tunnel stream with FIN (RFC 9220 / RFC 8441 §5).
        case tunnelClosed(streamID: QUICStreamID)
        /// The peer sent GOAWAY, asking us to stop opening streams above `streamID` (RFC 9114 §5.2).
        case goAway(streamID: QUICStreamID)
    }

    /// Where an outbound `send` is directed: a realized stream id, or a not-yet-opened role.
    public enum StreamTarget: Sendable, Equatable {
        /// A stream by its realized QUIC id (for example, a request stream we are responding on).
        case id(QUICStreamID)
        /// A stream by role — the driver resolves it to the id it minted for that role (RFC 9114 §3.2).
        case role(HTTP3StreamRole)
    }

    /// An outbound action for the driver to perform on the QUIC connection.
    public enum Action: Sendable, Equatable {
        /// Open a unidirectional stream for `role`, writing `preamble` first — the §6.2 Stream Type
        /// byte, plus the SETTINGS frame for the control stream (RFC 9114 §6.2.1).
        case openUniStream(role: HTTP3StreamRole, preamble: [UInt8])
        /// Send `bytes` on a stream, ending it with FIN when `fin` is set.
        case send(stream: StreamTarget, bytes: [UInt8], fin: Bool)
        /// Abruptly reset a request stream with a QUIC application error code (RFC 9114 §8).
        case resetStream(streamID: QUICStreamID, errorCode: UInt64)
        /// Close the whole connection with a QUIC application error code (CONNECTION_CLOSE).
        case closeConnection(errorCode: UInt64)
    }

    /// Whether a registered stream is bidirectional (a request) or unidirectional (control/QPACK/…).
    public enum StreamDirection: Sendable, Equatable {
        case bidirectional
        case unidirectional
    }

    /// The classified role of a peer stream within the engine.
    enum StreamKind: Sendable, Equatable {
        case unclassifiedUni  // a unidirectional stream whose §6.2 type byte has not been read yet
        case control
        case qpackEncoder
        case qpackDecoder
        case reserved  // an unknown unidirectional stream type — data is discarded
        case request  // a client-initiated bidirectional request stream
    }

    /// Per-stream receive state: the classified kind, the unconsumed byte buffer, and FIN.
    struct StreamState: Sendable {
        /// The dead-prefix size past which the receive buffer is compacted.
        ///
        /// Below it, advancing the cursor is O(1) and shifting would be a memmove per drain; above it
        /// the prefix is large enough that keeping it would let a busy stream's buffer grow without
        /// bound. The same threshold, for the same reason, as the HTTP/2 rolling buffer and the
        /// HTTP/1 keep-alive reader.
        static let compactionThreshold = 16_384

        var kind: StreamKind
        /// The stream's rolling receive buffer, and the read cursor into it (audit CR-F18).
        ///
        /// Octets are consumed by ADVANCING `bufferStart`, not by `removeFirst` — which, on a state
        /// record the table still shares, was both a memmove of the tail AND a copy-on-write copy of
        /// the whole buffer, on every frame batch and every QPACK instruction batch.
        var buffer: [UInt8] = []
        var bufferStart = 0
        var finReceived = false
        /// Whether the request HEADERS have been seen on a request stream (DATA-before-HEADERS guard,
        /// RFC 9114 §4.1).
        var sawHeaders = false
        /// Whether a trailing HEADERS block (trailers) has been seen — no frame may follow it (§4.1).
        var sawTrailers = false
        /// Whether the completed request has already been surfaced as an event (emit-once guard).
        var requestEmitted = false
        /// Extended CONNECT (RFC 9220): this request stream is a tunnel — its DATA frames are opaque
        /// tunnel bytes (not a request body), and FIN is `tunnelClosed`, not end-of-request.
        var isTunnel = false
        /// The Extended CONNECT `:protocol` (for example, `"websocket"`), surfaced with `extendedConnect`.
        var connectProtocol: String?
        /// Whether the `extendedConnect` event has been surfaced (emit-once guard for the tunnel open).
        var tunnelAnnounced = false
        /// The request being assembled on a request stream, and its body.
        var request: HTTPRequest?
        var body: [UInt8] = []
        /// The matched route's request-body cap (Phase 1.2), resolved at HEADERS time; `Int.max` when no
        /// route-specific limit applies.
        ///
        /// Enforced in `handleRequestData` before buffering.
        var effectiveBodyLimit = Int.max
        /// (Phase 1.4) whether the matched route consumes its body as a stream, resolved at HEADERS time.
        ///
        /// When set, the engine surfaces `requestHead` / `requestBodyChunk` / `requestEnd` instead of one
        /// buffered `request`, and drains `body` after each chunk so it never accumulates.
        var isStreaming = false
        /// Emit-once guard for the streaming `requestHead` event.
        var headEmitted = false
        /// Total request-body octets received, for the Phase 1.2 per-route cap — tracked separately from
        /// `body` because a streaming stream drains `body` after each delivered chunk.
        var bodyReceivedTotal = 0
        /// A request HEADERS section referencing dynamic-table entries not yet received, buffered with
        /// its Required Insert Count until the encoder stream delivers those inserts and the stream
        /// decodes once `insertCount ≥ RIC` (RFC 9204 §2.1.2 blocked stream).
        var blockedSection: (payload: [UInt8], requiredInsertCount: Int)?

        /// The octets received on this stream that no handler has consumed yet.
        ///
        /// What `buffer.count` meant before the cursor: a non-zero value at FIN is a frame whose
        /// Length ran past the end of the stream (RFC 9114 §7.1).
        var pendingOctets: Int { buffer.count - bufferStart }

        /// Reclaims the consumed prefix once it is worth reclaiming.
        ///
        /// `removeFirst` bounded the retained octets and the retained capacity for free; a cursor
        /// that never compacts is a leak. Fully drained — the common case — empties the buffer and
        /// keeps its storage for the next chunk; otherwise the dead prefix is shifted out only once
        /// it passes ``compactionThreshold``. Between those two, consuming costs nothing.
        mutating func reclaimBuffer() {
            if bufferStart >= buffer.count {
                buffer.removeAll(keepingCapacity: true)
                bufferStart = 0
                return
            }
            if bufferStart >= Self.compactionThreshold {
                buffer.removeFirst(bufferStart)
                bufferStart = 0
            }
        }

        /// Drops every buffered octet and releases the storage (RFC 9114 §6.2 — a reserved stream's
        /// data is discarded, and no more is expected).
        mutating func discardBuffer() {
            buffer.removeAll(keepingCapacity: false)
            bufferStart = 0
        }
    }

    let localSettings: HTTP3Settings
    let limits: HTTPLimits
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
    let resolveRoute: @Sendable (QUICStreamID, HTTPRequest) -> RequestBodyPolicy
    var decoder: QPACKDecoder
    var encoder: QPACKEncoder
    let frameDecoder: HTTP3FrameDecoder

    /// Queued outbound actions, drained by ``outbound()``.
    var actions: [Action] = []
    /// Per-stream receive state, keyed by QUIC stream id, with O(1) running buffered-body and
    /// blocked-section totals for the connection-wide budgets (see ``HTTP3StreamTable``).
    var streams = HTTP3StreamTable()

    /// The peer's critical stream ids — each a singleton; a second of any kind is a creation error.
    var peerControlStream: QUICStreamID?
    var peerQpackEncoderStream: QUICStreamID?
    var peerQpackDecoderStream: QUICStreamID?
    /// Whether the peer's control stream has delivered its mandatory first SETTINGS frame (§6.2.1).
    var peerSettingsReceived = false
    /// The peer's settings, applied from its SETTINGS frame.
    var remoteSettings = HTTP3Settings()
    /// The last GOAWAY id received — a subsequent GOAWAY must not increase it (RFC 9114 §5.2).
    var lastGoAwayID: UInt64?
    /// The highest client-initiated bidirectional (request) stream id seen, which fixes the boundary
    /// our own GOAWAY announces (RFC 9114 §5.2).
    var highestRequestStreamID: QUICStreamID?
    /// The request streams this connection has finished with (audit R5-P0c).
    ///
    /// Retirement is terminal: no record is ever created again for an id in here. The engine creates
    /// records lazily from whatever octets it is handed, so without this every path that retired a
    /// stream was undone by the next queued chunk for it — the record came back with a fresh parser
    /// buffer, a fresh share of the RFC 9114 §4.1 buffered-body budget and a fresh claim on the
    /// SETTINGS_QPACK_BLOCKED_STREAMS allowance (RFC 9204 §2.1.2), and the reset the peer had been
    /// charged for bought nothing.
    ///
    /// Bounded by construction rather than growing with the streams served — see
    /// ``HTTP3RetiredStreams`` for why a bare highest-id watermark is not sound on its own.
    var retiredStreams = HTTP3RetiredStreams()
    /// Whether ``beginGracefulShutdown()`` has already queued our GOAWAY — it is sent once, because a
    /// later one must not raise the boundary (RFC 9114 §5.2).
    var sentGoAway = false
    /// The highest MAX_PUSH_ID received — it must not decrease (RFC 9114 §7.2.7).
    var maxPushID: UInt64?
    /// Dynamic RFC 9218 §7.2 priorities updated via `PRIORITY_UPDATE` frames, keyed by request stream ID.
    var streamPriorities: [QUICStreamID: HTTPPriority] = [:]
    /// The injected monotonic clock the reset rolling window is measured against (RFC 9114 §8.1).
    let now: MonotonicNowProvider
    /// The rolling window the reset budget decays over (`limits.streamResetInterval`).
    var budgetWindow: RollingWindow
    /// Stream resets charged in the current window — peer RESET_STREAM and engine-emitted alike, so
    /// neither Rapid Reset (CVE-2023-44487) nor MadeYouReset (CVE-2025-8671) can bypass the cap.
    var streamResetCount = 0
    /// Cheap control-stream frames charged in the current window (repeated GOAWAY, MAX_PUSH_ID,
    /// CANCEL_PUSH, and unknown/GREASE frames) — mirrors HTTP/2's `chargeControlFrame()` defense.
    var controlFrameCount = 0

    /// The dynamic QPACK table capacity advertised when the caller does not pin one (RFC 9204 §3.2.3) —
    /// a modest default that lets a peer encoder compress requests without unbounded decoder memory.
    static let defaultQpackMaxTableCapacity = 4_096

    /// The number of streams that may be blocked on not-yet-received inserts at once (RFC 9204 §2.1.2 /
    /// SETTINGS_QPACK_BLOCKED_STREAMS) — a bound on the buffered-blocked-section memory.
    static let defaultQpackBlockedStreams = 16

    /// Creates a connection advertising `localSettings`, queuing the control + QPACK streams (§3.2).
    ///
    /// `now` is the monotonic clock the Rapid-Reset / MadeYouReset rolling window is measured against;
    /// it defaults to the live clock and a test injects a controllable one.
    public init(
        localSettings: HTTP3Settings = HTTP3Settings(),
        limits: HTTPLimits = .default,
        resolveRoute: @escaping @Sendable (QUICStreamID, HTTPRequest) -> RequestBodyPolicy = {
            _, _ in .unmatched
        },
        now: @escaping MonotonicNowProvider = LiveMonotonicClock.now
    ) {
        // Advertise a dynamic QPACK table the peer encoder may populate (RFC 9204 §3.2); a caller can
        // pin `qpackMaxTableCapacity` to 0 for static-only decoding. With blocked streams permitted
        // (§2.1.2) the decoder buffers a request that references inserts not yet received and decodes it
        // once they arrive; the decode bound is surfaced as MAX_FIELD_SECTION_SIZE.
        var advertised = localSettings
        if advertised.qpackMaxTableCapacity == 0 {
            advertised.qpackMaxTableCapacity = Self.defaultQpackMaxTableCapacity
            advertised.qpackBlockedStreams = Self.defaultQpackBlockedStreams
        }
        if advertised.maxFieldSectionSize == nil {
            advertised.maxFieldSectionSize = limits.maxHeaderListSize
        }
        self.localSettings = advertised
        self.limits = limits
        self.resolveRoute = resolveRoute
        self.decoder = QPACKDecoder(
            maxTableCapacity: advertised.qpackMaxTableCapacity, limits: limits
        )
        self.encoder = QPACKEncoder()
        // Two ceilings, because RFC 9114 gives the two frame classes different meanings.
        //
        // The control plane — a field section, SETTINGS, GOAWAY, an unknown or reserved type whose
        // payload must still be skipped (§7.2.8) — rides `maxHeaderListSize`, which is what §4.2.2 and
        // §7.2.4.1 actually bound: a *field section*, on the uncompressed name + value + 32 sizing.
        // (For HEADERS that is a conservative pre-decode filter — the QPACK block on the wire is never
        // larger than the list it decodes to — with QPACKDecoder enforcing the real bound after.)
        //
        // DATA rides the body budget. §7.2.1 defines DATA as "arbitrary, variable-length sequences of
        // bytes associated with HTTP request or response content" and gives it no ceiling; HTTP/3 has
        // no analogue of HTTP/2's SETTINGS_MAX_FRAME_SIZE (§7.1), because QUIC flow control
        // (RFC 9000 §4) is what bounds inbound data. So a peer is entitled to put a whole 16 MiB body
        // in one DATA frame, and charging that against the *header* limit rejected legitimate content
        // with a CONNECTION error (H3_EXCESSIVE_LOAD, §8.1) at 64 KiB — a limit whose own
        // documentation says "decoded header-list size". The bound is the larger of the request-body
        // ceiling and the WebSocket message ceiling, since RFC 9220 tunnel DATA is opaque WebSocket
        // octets governed by the latter and not by the body limit at all.
        //
        // This is a resource guard on ONE buffered frame, not the enforcement: a request body is still
        // bounded per stream by the matched route's `effectiveBodyLimit` and connection-wide by the
        // aggregate check in +Request, and a tunnel payload by the WebSocket engine's `maxMessageSize`.
        self.frameDecoder = HTTP3FrameDecoder(
            maxFrameSize: limits.maxHeaderListSize,
            maxDataFrameSize: max(limits.maxBodySize, limits.effectiveWebSocketMessageSize)
        )
        self.now = now
        self.budgetWindow = RollingWindow(
            start: now(), interval: limits.streamResetInterval.monotonicNanoseconds
        )
        // RFC 9114 §6.2.1 — the control stream opens with its type byte (0x00) then the SETTINGS frame;
        // §4.2 / RFC 9204 §4.2 — the QPACK encoder (0x02) and decoder (0x03) streams open with just
        // their type byte. We send no encoder-stream instructions yet (our *response* encoder is still
        // static-only); the peer's encoder may use the dynamic table we advertised, decoded inbound.
        let settingsFrame = HTTP3FrameWriter.frame(.settings, payload: advertised.encodePayload())
        actions.append(.openUniStream(role: .control, preamble: [0x00] + settingsFrame))
        actions.append(.openUniStream(role: .qpackEncoder, preamble: [0x02]))
        actions.append(.openUniStream(role: .qpackDecoder, preamble: [0x03]))
    }

    /// Registers a newly opened peer stream so the engine tracks it before bytes arrive.
    ///
    /// Optional — ``receive(_:_:fin:)`` auto-registers from the stream id's class — but the driver may
    /// call it as soon as QUIC surfaces the stream.
    ///
    /// A no-op for a stream already tracked, and for one already retired (audit R5-P0c): retirement is
    /// terminal, so an id at or below ``retiredRequestWatermark`` never gets a record again.
    public mutating func registerStream(_ id: QUICStreamID, direction: StreamDirection) {
        guard streams[id] == nil, !isRetired(id) else {
            return
        }
        streams[id] = StreamState(kind: direction == .unidirectional ? .unclassifiedUni : .request)
    }

    /// Whether `id` names a request stream this connection has already retired (audit R5-P0c).
    ///
    /// Only request streams are watermarked. The critical unidirectional streams are long-lived by
    /// design (RFC 9114 §6.2) and the driver never retires them, so they have nothing to be terminal
    /// about.
    func isRetired(_ id: QUICStreamID) -> Bool {
        retiredStreams.contains(id)
    }

    /// Removes the record for `id` and, for a request stream, advances the terminal watermark.
    ///
    /// The one way a request stream's record leaves the engine (audit R5-P0c). Every caller that used
    /// to clear `streams[id]` directly goes through here, so no removal can forget to make itself
    /// terminal — which is what a second, differently-spelled cleanup would inevitably do.
    @discardableResult
    mutating func retireRecord(_ id: QUICStreamID) -> StreamState? {
        let removed = streams.removeValue(forKey: id)
        streamPriorities.removeValue(forKey: id)
        retiredStreams.retire(id)
        return removed
    }

    /// Whether `streamID` still holds a field section blocked on not-yet-received QPACK inserts
    /// (RFC 9204 §2.1.2) — its request has not surfaced yet and will do so from *another* stream's
    /// receive, once the encoder stream delivers those inserts.
    ///
    /// The driver reads this when a stream's own task ends: a blocked stream's writer must stay
    /// reachable so the request can still be answered on it (audit addendum P0.3).
    public func isBlocked(_ streamID: QUICStreamID) -> Bool {
        streams[streamID]?.blockedSection != nil
    }

    /// Returns the most recent RFC 9218 priority signalled for `streamID` via `PRIORITY_UPDATE`,
    /// or `nil` if no dynamic update has been received for it.
    public func updatedPriority(of streamID: QUICStreamID) -> HTTPPriority? {
        streamPriorities[streamID]
    }

    /// What this connection still retains, in the quantities a peer can grow (audit REG-3).
    ///
    /// The driver reads it to check that resetting a stream on the wire actually retired the state
    /// behind it — a sans-I/O engine has no other way to learn a stream is gone.
    public var census: HTTP3ConnectionCensus {
        HTTP3ConnectionCensus(
            trackedStreams: streams.count,
            blockedSections: streams.blockedSectionCount,
            bufferedRequestBodyBytes: streams.totalBufferedBody,
            chargedStreamResets: streamResetCount
        )
    }

    /// Drains the queued outbound actions for the driver to perform.
    public mutating func outbound() -> [Action] {
        var drained: [Action] = []
        swap(&drained, &actions)
        return drained
    }

    /// Feeds inbound octets for one stream, with `fin` marking the stream's end, and returns any events
    /// they complete (RFC 9114).
    ///
    /// A connection-scoped error is fatal: it queues CONNECTION_CLOSE and rethrows so the driver closes.
    /// A stream-scoped error resets just that stream and the connection continues.
    public mutating func receive(
        _ streamID: QUICStreamID,
        _ bytes: [UInt8],
        fin: Bool
    ) throws(HTTP3Error) -> [Event] {
        var events: [Event] = []
        do {
            try process(streamID, bytes, fin: fin, into: &events)
        }
        catch {
            guard error.isConnectionError else {
                if let streamID = error.streamID {
                    actions.append(.resetStream(streamID: streamID, errorCode: error.code))
                    retireRecord(streamID)
                    chargeStreamReset()  // MadeYouReset parity: engine-emitted resets count too
                }
                return events
            }
            actions.append(.closeConnection(errorCode: error.code))
            throw error
        }
        return events
    }

    /// Reacts to a peer RESET_STREAM on `streamID` (RFC 9114 §8 / QUIC RESET_STREAM).
    ///
    /// Drops the stream and charges the Rapid Reset analog: too many resets of active streams trip
    /// H3_EXCESSIVE_LOAD, queuing CONNECTION_CLOSE for the driver (RFC 9114 §8.1).
    public mutating func resetStream(_ streamID: QUICStreamID, errorCode _: UInt64) -> [Event] {
        if let state = retireRecord(streamID), state.kind == .request {
            chargeStreamReset()
        }
        return []
    }

    /// Charges one stream reset against the rolling budget — a peer RESET_STREAM or an engine-emitted
    /// reset alike — queuing CONNECTION_CLOSE with H3_EXCESSIVE_LOAD past the cap (RFC 9114 §8.1).
    ///
    /// The count decays each `streamResetInterval` (a *rate*, not a per-connection total), and charging
    /// engine-emitted resets too mirrors the HTTP/2 abuse budget — so neither Rapid Reset
    /// (CVE-2023-44487) nor MadeYouReset (CVE-2025-8671) can bypass it.
    mutating func chargeStreamReset() {
        decayBudgetsIfElapsed()
        streamResetCount += 1
        if streamResetCount > limits.maxStreamResetsPerInterval {
            actions.append(.closeConnection(errorCode: HTTP3ErrorCode.h3ExcessiveLoad.rawValue))
        }
    }

    /// Charges one cheap control-stream frame (GOAWAY, CANCEL_PUSH, MAX_PUSH_ID, or unknown/GREASE
    /// frame) against the rolling flood budget, tripping `H3_EXCESSIVE_LOAD` past the cap.
    mutating func chargeControlFrame() throws(HTTP3Error) {
        decayBudgetsIfElapsed()
        controlFrameCount += 1
        guard controlFrameCount <= limits.maxControlFramesPerInterval else {
            throw .connection(.h3ExcessiveLoad, "excessive control-stream frames")
        }
    }

    private mutating func decayBudgetsIfElapsed() {
        guard budgetWindow.rolledOver(at: now()) else {
            return
        }
        streamResetCount = 0
        controlFrameCount = 0
    }

    /// Dispatches buffered stream bytes to the handler for the stream's classified kind.
    private mutating func process(
        _ streamID: QUICStreamID,
        _ bytes: [UInt8],
        fin: Bool,
        into events: inout [Event]
    ) throws(HTTP3Error) {
        // RFC 9114 §6.1: HTTP/3 request streams are client-initiated bidirectional; the protocol does
        // not use server-initiated bidirectional streams. The sans-I/O engine validates the id class
        // itself rather than trusting the transport to deliver only client streams (audit P0-16).
        if streams[streamID] == nil, streamID.kind == .serverBidirectional {
            throw .connection(.h3StreamCreationError, "a server-initiated bidirectional stream")
        }
        // A stream retired while these octets were still in flight is *gone* (audit R5-P0c): the peer
        // was reset or answered, and RFC 9000 §3.2 lets the receiver discard what is still arriving.
        // Buffering it would rebuild the record the retirement just removed.
        guard buffer(bytes, on: streamID, fin: fin) else {
            return
        }
        try dispatch(streamID, into: &events)
    }

    /// Appends an inbound chunk to a stream's rolling receive buffer, recording FIN.
    ///
    /// Deliberately its own function so no copy of the record — and therefore no second reference to
    /// its buffer — is alive while ``dispatch(_:into:)`` runs. The handlers take that buffer out of
    /// the table to walk it and put it back with `removeAll(keepingCapacity:)`; a stray live copy
    /// would make that reclaim see a shared buffer and allocate a fresh one, discarding the capacity
    /// the rolling buffer exists to reuse. Measured: one wire-sized allocation per receive with the
    /// copy alive, none without it (audit CR-F18).
    ///
    /// - Returns: `false` when the stream has already been retired, so the octets are discarded and
    ///   no record is created for it (audit R5-P0c).
    private mutating func buffer(
        _ bytes: [UInt8], on streamID: QUICStreamID, fin: Bool
    ) -> Bool {
        // `removeValue` (not a subscript read) hands sole ownership of the receive buffer to `state`,
        // so the append below lands in place. A subscript read would leave the table sharing that
        // buffer, making every inbound chunk copy the whole thing first — O(n²) over a stream that
        // arrives in pieces, which is every stream.
        var state: StreamState
        if let tracked = streams.removeValue(forKey: streamID) {
            state = tracked
        }
        else {
            guard !isRetired(streamID) else {
                return false
            }
            state = StreamState(kind: streamID.isUnidirectional ? .unclassifiedUni : .request)
        }
        state.buffer.append(contentsOf: bytes)
        if fin { state.finReceived = true }
        // Track the request-stream high-water mark so a graceful GOAWAY can name the first stream we
        // will not process (RFC 9114 §5.2).
        if state.kind == .request {
            highestRequestStreamID = Swift.max(highestRequestStreamID ?? streamID, streamID)
        }
        streams[streamID] = state
        return true
    }

    /// Reads a stream's classified kind and routes it to the matching handler (RFC 9114 §6).
    mutating func dispatch(
        _ streamID: QUICStreamID,
        into events: inout [Event]
    ) throws(HTTP3Error) {
        guard let kind = streams[streamID]?.kind else {
            return
        }
        try dispatchClassified(streamID, kind: kind, into: &events)
    }

    /// Runs the handler for a stream's classified `kind` (the handlers live in +Streams / +Request).
    ///
    /// A still-`unclassifiedUni` unidirectional stream goes to ``classifyUniStream(_:into:)``, which
    /// reads its §6.2 Stream Type and then routes the buffered remainder back here directly under the
    /// now-known kind — so classification never re-enters ``dispatch(_:into:)`` (the engine stays
    /// recursion-free).
    mutating func dispatchClassified(
        _ streamID: QUICStreamID,
        kind: StreamKind,
        into events: inout [Event]
    ) throws(HTTP3Error) {
        switch kind {
            case .unclassifiedUni:
                try classifyUniStream(streamID, into: &events)
            case .control:
                try processControlStream(streamID, into: &events)
            case .qpackEncoder:
                try processQpackEncoderStream(streamID, into: &events)
            case .qpackDecoder:
                try processQpackDecoderStream(streamID)
            case .reserved:
                // §6.2 — an unknown unidirectional stream type: discard its buffered data, and drop
                // the record itself once the stream ends. Nothing more is expected on it, and a peer
                // that opens reserved streams should not leave one record behind per stream for the
                // life of the connection (CWE-770); what is open at any moment stays bounded by the
                // transport's own concurrent-unidirectional-stream limit (RFC 9000 §4.6).
                streams[streamID]?.discardBuffer()
                if streams[streamID]?.finReceived == true {
                    retireRecord(streamID)
                }
            case .request:
                try processRequestStream(streamID, into: &events)
        }
    }
}
