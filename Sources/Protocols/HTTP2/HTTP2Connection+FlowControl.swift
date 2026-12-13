//
//  HTTP2Connection+FlowControl.swift
//  HTTP2
//
//  RFC 9113 §6.9 — the connection's flow-control half: inbound DATA accounting, the inbound
//  WINDOW_UPDATE that opens the send windows, the INITIAL_WINDOW_SIZE shift, and the send-side flusher
//  that releases queued response DATA as those windows allow. Kept beside HTTP2Connection.swift so the
//  core file stays focused on the receive pump.
//
//  Receive accounting is split in two (2026-07-31 audit, F2/F4). `debitReceiveWindows` charges the
//  peer's octets against both windows; `creditReceiveWindows` gives them back with a WINDOW_UPDATE at
//  the half-window. The BUFFERED path does both at arrival (`consumeReceiveWindows`) because
//  `streams.totalBufferedBody` already bounds it connection-wide. The GATED paths — an RFC 8441 tunnel
//  and a Phase 1.4 streaming route, neither of which is covered by that aggregate — debit only, and the
//  driver credits back through ``HTTP2Connection/replenishReceiveWindow(_:consumed:)`` as the handler
//  consumes. That makes the windows themselves the memory watermarks: at most
//  `connectionReceiveWindow` unconsumed application octets exist per connection, whatever the peer,
//  the stream count, or the route body limit does (ADR 0006).
//

internal import AemiKernel
internal import Contracts
internal import HTTPCore

extension HTTP2Connection {
    @Proof(
        .realizes,
        .tla("HTTP2FlowControl!OutstandingMatchesActiveStreams"),
        note:
            "restores StreamRecord on every stream-scoped throw so retireStream returns receiveOutstanding"
    )
    @Proof(
        .realizes,
        .tla("HTTP2FlowControl!BoundedUnconsumedMemory"),
        note: "DATA payload bounded by both connection and stream receive windows"
    )
    mutating func receiveData(
        _ frame: BorrowedFrame<HTTP2FrameHeader>,
        into events: inout [Event]
    ) throws(HTTP2Error) {
        let streamID = frame.header.streamID
        // `removeValue` (not a subscript read) hands sole ownership of the record's body buffer to
        // `record`, so the append below mutates it in place. A subscript read would leave the dict
        // sharing the buffer, making every DATA frame copy the whole accumulated body — O(n²) over a
        // streamed upload. Any thrown error before `record` is stored back must restore it so a
        // stream-scoped error's `retireStream` still returns `record.receiveOutstanding` (§6.9.1).
        guard var record = streams.removeValue(forKey: streamID) else {
            // DATA on a recently-closed stream is a STREAM_CLOSED stream error (§5.1); on a
            // never-opened (idle) stream it is a connection PROTOCOL_ERROR (audit F1).
            if isRecentlyClosed(streamID) {
                throw .stream(streamID, .streamClosed, "DATA on a closed stream")
            }
            throw .connection(.protocolError, "DATA on an unopened stream")
        }
        do {
            try applyDataFrame(streamID, &record, frame: frame, into: &events)
        }
        catch {
            if streams[streamID] == nil {
                streams[streamID] = record
            }
            throw error
        }
    }

    private mutating func applyDataFrame(
        _ streamID: HTTP2StreamID,
        _ record: inout StreamRecord,
        frame: BorrowedFrame<HTTP2FrameHeader>,
        into events: inout [Event]
    ) throws(HTTP2Error) {
        // The entire DATA payload (incl. any padding) is flow-controlled (RFC 9113 §6.9.1).
        let length = frame.payload.byteCount
        guard length <= connectionReceiveWindow else {
            throw .connection(.flowControlError, "DATA exceeded the connection receive window")
        }
        guard length <= record.receiveWindow else {
            throw .stream(streamID, .flowControlError, "DATA exceeded the stream receive window")
        }
        // CVE-2019-9518: a zero-length DATA frame that does not end the stream consumes no flow-control
        // window and carries no body — charge the cheap-frame budget so a flood trips ENHANCE_YOUR_CALM.
        if length == 0, !frame.header.flags.contains(.endStream) {
            try chargeControlFrame()
        }
        // The body is a sub-span of the frame's payload — still the octets in the connection's inbound
        // buffer, never a copy of them (audit CR-F18).
        let body = frame.payload.extracting(try Self.dataBodyRange(frame))
        let endStream = frame.header.flags.contains(.endStream)
        try record.stream.receiveData(endStream: endStream)
        // A tunnel stream's DATA is opaque (RFC 8441 §5): surface it as tunnel bytes, never buffered as
        // a request body nor bounded by the body limit — so its window is CONSUMPTION-GATED (audit F2).
        // Debit only: the peer may run exactly one `streamReceiveWindow` ahead of the tunnel's handler,
        // and the driver credits it back through `replenishReceiveWindow` as that handler takes bytes.
        if record.isTunnel {
            debitReceiveWindows(&record, by: length)
            flushAccruedReceiveWindows(streamID, &record, endStream: endStream)
            streams[streamID] = record
            if body.byteCount > 0 {
                // The one copy that has to exist: the event outlives the borrowed buffer.
                let bytes = body.copyBytes()
                events.append(.tunnelData(streamID: streamID, bytes: bytes))
            }
            if endStream { events.append(.tunnelClosed(streamID: streamID)) }
            return
        }
        // A streaming route (Phase 1.4) delivers each chunk as it arrives rather than buffering the body
        // to END_STREAM; the dedicated helper keeps this function within its complexity budget.
        if record.isStreaming {
            try receiveStreamingData(
                streamID, &record, body: body, length: length, endStream: endStream, into: &events
            )
            return
        }
        guard record.body.count + body.byteCount <= record.effectiveBodyLimit else {
            throw .stream(streamID, .enhanceYourCalm, "request body exceeds the route limit")
        }
        // Bound the connection's *total* buffered (un-dispatched) request body across all streams, not
        // just per-stream: the receive window replenishes during buffering, so without this a peer that
        // opens many concurrent streams could buffer maxConcurrentStreams × maxBodySize before any
        // END_STREAM dispatches them — a memory-exhaustion vector. The current stream's record was
        // removed above, so `totalBufferedBody` is exactly the rest; add this stream's running +
        // incoming bytes (RFC 9113 §6.9). O(1) — the table maintains the sum (see ``HTTP2StreamTable``).
        // The bound stretches to this stream's route cap when a route RAISED it above the global
        // (Phase 1.2) — total memory stays bounded by the largest declared route limit.
        let aggregateLimit = max(limits.maxBodySize, record.effectiveBodyLimit)
        guard streams.totalBufferedBody + record.body.count + body.byteCount <= aggregateLimit
        else {
            throw .stream(
                streamID,
                .enhanceYourCalm,
                "connection request-body buffer exceeds the limit"
            )
        }
        body.appendBytes(to: &record.body)
        consumeReceiveWindows(streamID, &record, by: length, endStream: endStream)
        streams[streamID] = record
        if endStream {
            try emitRequest(streamID, into: &events)
        }
    }

    /// Delivers a streaming route's DATA chunk incrementally (Phase 1.4): bound the running total against
    /// the per-route cap, debit the receive window, surface the chunk, and end the body at END_STREAM.
    ///
    /// **Consumption-gated** (audit F4): the window is debited on arrival and credited only as the
    /// handler takes each chunk, so unconsumed memory is bounded by ``HTTPLimits/streamReceiveWindow``
    /// per stream and ``HTTPLimits/connectionReceiveWindow`` per connection — not by the per-route body
    /// cap, which the streaming path never had a connection-level aggregate for (ADR 0006).
    private mutating func receiveStreamingData(
        _ streamID: HTTP2StreamID,
        _ record: inout StreamRecord,
        body: RawSpan,
        length: Int,
        endStream: Bool,
        into events: inout [Event]
    ) throws(HTTP2Error) {
        record.bodyReceivedTotal += body.byteCount
        guard record.bodyReceivedTotal <= record.effectiveBodyLimit else {
            throw .stream(streamID, .enhanceYourCalm, "request body exceeds the route limit")
        }
        debitReceiveWindows(&record, by: length)
        flushAccruedReceiveWindows(streamID, &record, endStream: endStream)
        streams[streamID] = record
        if body.byteCount > 0 {
            // The one copy that has to exist: the chunk is handed to the driver and outlives the
            // borrowed inbound buffer. The engine no longer makes a second one before this.
            let bytes = body.copyBytes()
            events.append(.requestBodyChunk(streamID: streamID, bytes: bytes))
        }
        if endStream {
            try emitRequestEnd(streamID, into: &events)
        }
    }

    /// The range of a DATA frame's body within its payload, past the PADDED pad-length and padding.
    ///
    /// A pad length that is not strictly less than the payload is a PROTOCOL_ERROR (RFC 9113 §6.1).
    static func dataBodyRange(
        _ frame: BorrowedFrame<HTTP2FrameHeader>
    ) throws(HTTP2Error) -> Range<Int> {
        let count = frame.payload.byteCount
        guard frame.header.flags.contains(.padded) else {
            return 0 ..< count
        }
        guard count > 0 else {
            throw .connection(.protocolError, "DATA pad length exceeds the payload")
        }
        let padLength = Int(frame.payload.loadU8(0))
        guard padLength < count else {
            throw .connection(.protocolError, "DATA pad length exceeds the payload")
        }
        return 1 ..< (count - padLength)
    }

    /// Accounts `length` arriving octets against both receive windows, crediting nothing back (§6.9).
    ///
    /// The debit half of the split. On a **consumption-gated** stream this is all that happens on
    /// arrival: the peer's window shrinks by what it sent and only re-opens once the handler has
    /// actually taken those octets (``creditReceiveWindows(_:_:by:endStream:)``, driven by
    /// ``replenishReceiveWindow(_:consumed:)``). The debited-but-not-yet-credited total is the
    /// connection's *unconsumed application bytes* — which is exactly why the flow-control windows can
    /// serve as the memory watermarks with no parallel accounting (ADR 0006).
    mutating func debitReceiveWindows(_ record: inout StreamRecord, by length: Int) {
        connectionReceiveWindow -= length
        connectionReceiveOutstanding += length
        record.receiveWindow -= length
        record.receiveOutstanding += length
    }

    /// Releases previously accrued credit if debiting just drove remaining headroom below half the
    /// window, preserving the anti-stall invariant on gated streams (RFC 9113 §6.9).
    @Proof(
        .realizes,
        .tla("HTTP2FlowControl!AntiStallThreshold"),
        note: "flushes accrued credit whenever debiting drives remaining window below half"
    )
    private mutating func flushAccruedReceiveWindows(
        _ streamID: HTTP2StreamID,
        _ record: inout StreamRecord,
        endStream: Bool
    ) {
        if Self.shouldRelease(
            accrued: connectionReceiveConsumed,
            remaining: connectionReceiveWindow,
            window: limits.connectionReceiveWindow
        ) {
            writer.writeWindowUpdate(.connection, increment: connectionReceiveConsumed)
            connectionReceiveWindow += connectionReceiveConsumed
            connectionReceiveConsumed = 0
        }
        if !endStream,
            Self.shouldRelease(
                accrued: record.receiveConsumed,
                remaining: record.receiveWindow,
                window: localSettings.initialWindowSize
            )
        {
            writer.writeWindowUpdate(streamID, increment: record.receiveConsumed)
            record.receiveWindow += record.receiveConsumed
            record.receiveConsumed = 0
        }
    }

    /// Credits `consumed` octets back to both receive windows, emitting a WINDOW_UPDATE for each once
    /// half that window has accrued so a large upload keeps flowing (RFC 9113 §6.9).
    ///
    /// Batching at the half-window bounds the WINDOW_UPDATE frame count. The credit is clamped to what
    /// this stream actually still owes, so a mis-reporting consumer can never manufacture window. The
    /// stream window is not credited after END_STREAM — no further DATA can arrive on it — but the
    /// *connection* window always is: it outlives every stream (§6.9.1).
    @Proof(
        .realizes,
        .tla("HTTP2FlowControl!StreamWindowConservation"),
        note: "clamped credit preserves stream window + outstanding + consumed conservation"
    )
    mutating func creditReceiveWindows(
        _ streamID: HTTP2StreamID,
        _ record: inout StreamRecord,
        by consumed: Int,
        endStream: Bool
    ) {
        let credit = min(consumed, record.receiveOutstanding)
        guard credit > 0 else {
            return
        }
        creditConnectionReceiveWindow(by: credit)
        record.receiveOutstanding -= credit
        record.receiveConsumed += credit
        guard
            !endStream,
            Self.shouldRelease(
                accrued: record.receiveConsumed,
                remaining: record.receiveWindow,
                window: localSettings.initialWindowSize
            )
        else {
            return
        }
        writer.writeWindowUpdate(streamID, increment: record.receiveConsumed)
        record.receiveWindow += record.receiveConsumed
        record.receiveConsumed = 0
    }

    /// Whether accrued credit should go out now as a WINDOW_UPDATE (RFC 9113 §6.9).
    ///
    /// Two triggers, and the second is not an optimization but a liveness requirement. Batching at the
    /// half-window bounds the frame count, but it assumes credit accrues as fast as the window drains —
    /// which stops being true once *some other* stream holds credit indefinitely, because that stream's
    /// share never comes back and the accrued counter never reaches half. The peer is then stalled while
    /// the server sits on credit it has already earned. So also release whenever the peer has burned
    /// past half its window and anything at all is owed.
    static func shouldRelease(accrued: Int, remaining: Int, window: Int) -> Bool {
        guard accrued > 0 else {
            return false
        }
        return accrued * 2 >= window || remaining * 2 < window
    }

    /// Credits `consumed` octets back to the connection window alone, emitting a stream-0 WINDOW_UPDATE
    /// at the half-window (RFC 9113 §6.9.1).
    ///
    /// Split out because a retired stream must still return its outstanding credit here — the
    /// connection window is shared and outlives any single stream, so leaking a reset upload's octets
    /// would permanently shrink every future stream's headroom.
    @Proof(
        .realizes,
        .tla("HTTP2FlowControl!ConnectionWindowConservation"),
        note: "connection window + outstanding + consumed always equals connectionReceiveWindow"
    )
    mutating func creditConnectionReceiveWindow(by consumed: Int) {
        guard consumed > 0 else {
            return
        }
        connectionReceiveOutstanding -= consumed
        connectionReceiveConsumed += consumed
        guard
            Self.shouldRelease(
                accrued: connectionReceiveConsumed,
                remaining: connectionReceiveWindow,
                window: limits.connectionReceiveWindow
            )
        else {
            return
        }
        writer.writeWindowUpdate(.connection, increment: connectionReceiveConsumed)
        connectionReceiveWindow += connectionReceiveConsumed
        connectionReceiveConsumed = 0
    }

    /// Debits then immediately credits `length` octets — arrival-replenish, for the **buffered** path.
    ///
    /// A buffered request is already bounded connection-wide by `streams.totalBufferedBody`
    /// (`receiveData` above), so its window may re-open the moment DATA lands: the peer is allowed to
    /// run ahead of the handler because the aggregate buffer cap, not the window, is what bounds it.
    /// Only the gated paths (tunnel, streaming route) debit without crediting.
    mutating func consumeReceiveWindows(
        _ streamID: HTTP2StreamID,
        _ record: inout StreamRecord,
        by length: Int,
        endStream: Bool
    ) {
        debitReceiveWindows(&record, by: length)
        creditReceiveWindows(streamID, &record, by: length, endStream: endStream)
    }

    /// Releases as much pending response body as the send windows allow, in frame-sized chunks.
    ///
    /// Sends `record`'s queued body in `SETTINGS_MAX_FRAME_SIZE` chunks while the connection and
    /// stream send windows have room (RFC 9113 §6.9); the remainder stays queued for a later
    /// WINDOW_UPDATE. Each chunk's payload is appended as a slice — no per-frame intermediate `Array`.
    /// The stream is dropped only once fully flushed and closed; otherwise it is written back so its
    /// pending tail and windows survive.
    @Proof(
        .realizes,
        .tla("HTTP2SendFlowControl!SendByteConservation"),
        note:
            "every queued byte is either written to the wire or preserved in pending[pendingOffset...]"
    )
    @Proof(
        .realizes,
        .tla("HTTP2SendFlowControl!BoundedSendWindows"),
        note: "reserve never exceeds available connection or stream send window"
    )
    mutating func flushStream(_ streamID: HTTP2StreamID, _ record: inout StreamRecord) {
        let maxFrame = max(1, remoteSettings.maxFrameSize)
        while record.pendingOffset < record.pending.count {
            let room = min(connectionSendWindow.available, record.sendWindow.available)
            guard room > 0 else { break }  // windows exhausted — wait for a WINDOW_UPDATE
            let chunk = min(room, maxFrame, record.pending.count - record.pendingOffset)
            let end = record.pendingOffset + chunk
            let isLast = end == record.pending.count
            writer.writeData(
                streamID: streamID,
                endStream: isLast && record.pendingEndStream,
                record.pending[record.pendingOffset ..< end]
            )
            record.pendingOffset = end
            _ = connectionSendWindow.reserve(chunk)
            _ = record.sendWindow.reserve(chunk)
        }
        let fullyFlushed = record.pendingOffset >= record.pending.count
        guard !(fullyFlushed && record.stream.state == .closed) else {
            // Closed cleanly via END_STREAM: a late DATA is a survivable STREAM_CLOSED (audit F1), but a
            // HEADERS reusing this id is a connection error — the id cannot reopen (RFC 9113 §5.1).
            // `retire` also hands back any receive credit the handler never consumed (§6.9.1).
            retire(streamID, &record, reason: .endStream)
            return
        }
        // Reclaim the already-sent prefix, but only once it reaches half the buffer — so the amortized
        // shifting cost is O(n), not O(n²). A large response drained over many WINDOW_UPDATEs previously
        // `removeFirst`-shifted its whole remaining tail on EVERY partial flush (≈ n× the response size in
        // memmoves). The `pendingOffset` cursor already skips the sent prefix on each write; this reclaim
        // only bounds a long-lived tunnel's queue (RFC 8441 §5), so doing it lazily is safe.
        if record.pendingOffset > 0, record.pendingOffset * 2 >= record.pending.count {
            record.pending.removeFirst(record.pendingOffset)
            record.pendingOffset = 0
        }
        streams[streamID] = record
    }

    /// Flushes every stream that still has pending DATA — the connection send window just grew.
    ///
    /// RFC 9218 §4: the connection send window is a shared resource, so when it is the bottleneck a
    /// server releases higher-priority responses first. The ready streams are ordered by ascending
    /// urgency (0 = most urgent), ties broken by stream id for a deterministic order, before each is
    /// drained — so a congested connection serves a more urgent response ahead of a less urgent one
    /// competing for the same window. (HTTP/3 needs no equivalent: its streams are independent tasks
    /// with per-stream transport backpressure, so there is no shared flush to order.)
    @Proof(
        .realizes,
        .tla("HTTP2SendFlowControl!PriorityUrgencyOrder"),
        note:
            "flushes ready streams in ascending RFC 9218 urgency order with deterministic stream-id tiebreak"
    )
    @Proof(
        .realizes,
        .tla("HTTP2SendFlowControl!NoStalledReadyStream"),
        note: "drains every ready stream until pending bytes or connectionSendWindow are exhausted"
    )
    @discardableResult
    mutating func flushAll() -> Bool {
        // Collect only streams with pending DATA, so a WINDOW_UPDATE that unblocks nothing (e.g. an
        // idle-stream flood) doesn't allocate + sort the ENTIRE stream map. Returns whether any stream was
        // ready — the caller charges a no-op connection WINDOW_UPDATE against the control-frame budget.
        var ready = streams.compactMap {
            $0.value.pendingOffset < $0.value.pending.count
                ? (id: $0.key, urgency: $0.value.urgency) : nil
        }
        guard !ready.isEmpty else {
            return false
        }
        ready.sort { $0.urgency != $1.urgency ? $0.urgency < $1.urgency : $0.id < $1.id }
        for entry in ready {
            guard var record = streams.removeValue(forKey: entry.id) else { continue }
            flushStream(entry.id, &record)
        }
        return true
    }

    /// Applies a received WINDOW_UPDATE, replenishing the connection or a stream's send window and
    /// flushing any DATA that was waiting on it (RFC 9113 §6.9).
    mutating func receiveWindowUpdate(_ frame: BorrowedFrame<HTTP2FrameHeader>) throws(HTTP2Error) {
        guard frame.payload.byteCount == 4 else {
            throw .connection(.frameSizeError, "WINDOW_UPDATE payload must be 4 octets")
        }
        // The high bit is reserved; the increment is the low 31 bits (RFC 9113 §6.9.1).
        let increment = Int(
            frame.payload.loadBE32(0)
                & 0x7FFF_FFFF
        )
        guard frame.header.streamID != .connection else {
            switch connectionSendWindow.increase(by: increment) {
                case .applied:
                    // Charge a connection WINDOW_UPDATE that unblocked no pending DATA: a flood of them is
                    // cheap for a peer to send and otherwise escapes the control-frame budget.
                    if !flushAll() { try chargeControlFrame() }
                case .zeroIncrement:
                    throw .connection(.protocolError, "WINDOW_UPDATE increment must be non-zero")
                case .overflow:
                    throw .connection(.flowControlError, "connection send window exceeded 2^31-1")
            }
            return
        }
        // A WINDOW_UPDATE for an idle stream (never opened) is a connection PROTOCOL_ERROR (RFC 9113
        // §5.1); for a stream the server has already closed and dropped it is ignored (§6.9).
        guard var record = streams.removeValue(forKey: frame.header.streamID) else {
            guard frame.header.streamID <= lastPeerStreamID else {
                throw .connection(.protocolError, "WINDOW_UPDATE on an idle stream")
            }
            // A WINDOW_UPDATE on an already-closed stream is ignored (§6.9) — but charge it: a flood is
            // cheap to send and otherwise unbudgeted.
            try chargeControlFrame()
            return
        }
        switch record.sendWindow.increase(by: increment) {
            case .applied:
                flushStream(frame.header.streamID, &record)
            case .zeroIncrement:
                streams[frame.header.streamID] = record
                throw .stream(
                    frame.header.streamID,
                    .protocolError,
                    "WINDOW_UPDATE increment must be non-zero"
                )
            case .overflow:
                streams[frame.header.streamID] = record
                throw .stream(
                    frame.header.streamID,
                    .flowControlError,
                    "stream send window exceeded 2^31-1"
                )
        }
    }

    /// Shifts every open stream's send window by `delta` after SETTINGS_INITIAL_WINDOW_SIZE changes
    /// (RFC 9113 §6.9.2), flushing any DATA a positive shift unblocks in RFC 9218 urgency order.
    ///
    /// Two-phase atomic check: validates every open stream before mutating or flushing so an overflow
    /// on any stream rejects the SETTINGS frame without partially emitting DATA frames.
    mutating func shiftStreamSendWindows(by delta: Int) throws(HTTP2Error) {
        if delta > 0 {
            for (_, record) in streams
            where !HTTP2FlowControlWindow.canIncreaseWindow(
                size: record.sendWindow.size,
                delta: delta
            ) {
                throw .connection(.flowControlError, "stream send window exceeded 2^31-1")
            }
        }
        for streamID in Array(streams.keys) {
            guard var record = streams.removeValue(forKey: streamID) else { continue }
            _ = record.sendWindow.shiftInitial(by: delta)
            streams[streamID] = record
        }
        if delta > 0 {
            _ = flushAll()
        }
    }
}
