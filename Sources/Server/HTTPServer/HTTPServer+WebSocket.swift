//
//  HTTPServer+WebSocket.swift
//  HTTPServer
//
//  RFC 6455 §4 — the server's WebSocket integration: detect the Upgrade request, complete the
//  handshake (101 Switching Protocols), then drive the sans-I/O ``WebSocketConnection`` over the
//  transport for the connection's lifetime — reading frames, dispatching events to the application
//  handler, and flushing the frames it asks to send, until a Close, EOF, idle timeout, or I/O error.
//

internal import Foundation
internal import HTTP1
internal import HTTP2
internal import HTTPConcurrency
internal import HTTPCore
internal import HTTPTransport
internal import WebSocket

extension HTTPServer {
    /// Whether `request` offers the `websocket` token in its `Upgrade` header (RFC 6455 §4.2.1).
    ///
    /// A routing pre-check only — ``WebSocketHandshake`` performs the strict §4.2.1 validation.
    static func isWebSocketUpgrade(_ request: HTTPRequest) -> Bool {
        for value in request.headerFields.values(for: .upgrade) {
            for token in value.split(separator: ",")
            where token.trimmingCharacters(in: .whitespaces).lowercased() == "websocket" {
                return true
            }
        }
        return false
    }

    /// Completes the opening handshake (RFC 6455 §4.2) and, on success, drives the connection; a
    /// malformed upgrade gets the rejection status (§4.4) and the connection is left to close.
    func serveWebSocket(
        _ connection: any TransportConnection,
        deadline: IdleDeadline,
        request: HTTPRequest,
        handler: any WebSocketHandler,
        hub: WebSocketHub?,
        topic: String?,
        carryover: [UInt8]
    ) async {
        // Cross-site WebSocket hijacking defense (RFC 6455 §10.2, CWE-1385): the handshake is exempt
        // from the Same-Origin Policy and CORS, so reject a disallowed Origin with 403 before
        // completing the upgrade. The default policy admits only a no-Origin (non-browser) client; apps
        // allowlist trusted browser origins via the handler.
        guard handler.isOriginAllowed(request.headerFields[.origin]) else {
            let rejection = ResponseSerializer.serialize(HTTPResponse(status: .forbidden))
            try? await connection.send(rejection)
            return
        }
        let accepted: HTTPResponse
        do {
            accepted = try WebSocketHandshake.response(to: request, preferNoContextTakeover: true)
        }
        catch {
            let rejection = ResponseSerializer.serialize(
                HTTPResponse(status: error.rejectionStatus)
            )
            try? await connection.send(rejection)
            return
        }
        guard (try? await connection.send(ResponseSerializer.serialize(accepted))) != nil else {
            return
        }
        // The 101 already echoed permessage-deflate (with no_context_takeover to bound per-socket RAM);
        // enable matching parameters on the engine too (§5.1 / §7.1.1).
        let permessageDeflate = WebSocketHandshake.negotiatePermessageDeflate(
            request.headerFields, preferNoContextTakeover: true
        )
        await driveWebSocket(
            connection,
            deadline: deadline,
            handler: handler,
            hub: hub,
            topic: topic,
            carryover: carryover,
            permessageDeflate: permessageDeflate
        )
    }

    /// Pumps the ``WebSocketConnection`` over `connection` until a Close, EOF, idle timeout, or send
    /// failure (RFC 6455 §6).
    ///
    /// A reader task feeds inbound bytes, and a hub (Phase 2.7) feeds broadcasts, to the pump — so the
    /// server can push a frame without the pump blocking on `receive`. The two travel by *different*
    /// routes because they need opposite policies (2026-07-31 audit, finding 1): transport octets go
    /// through a lossless, byte-watermarked ``BoundedByteChannel`` that parks the reader — and so
    /// closes the peer's TCP window — while broadcasts go through a bounded ``WebSocketBroadcastMailbox``
    /// with a counted drop. Only payload-free tickets travel on the ``WebSocketWakeup`` stream itself.
    private func driveWebSocket(
        _ connection: any TransportConnection,
        deadline: IdleDeadline,
        handler: any WebSocketHandler,
        hub: WebSocketHub?,
        topic: String?,
        carryover: [UInt8],
        permessageDeflate: PermessageDeflateParameters?
    ) async {
        // The frame cap rides the message cap: a single frame can never legitimately exceed the
        // message it belongs to, so a smaller standalone frame default would spuriously reject
        // cap-legal unfragmented messages (RFC 6455 §5.4 — Autobahn 9.1/9.2 send up to 16 MiB in
        // one frame).
        var engine = WebSocketConnection(
            maxFrameSize: limits.effectiveWebSocketMessageSize,
            maxMessageSize: limits.effectiveWebSocketMessageSize,
            permessageDeflate: permessageDeflate
        )
        // `.unbounded` is safe here precisely because the payloads moved out: an inbound ticket is 1:1
        // with a chunk the channel caps at `maxQueuedInboundChunks`, and the broadcast edge is
        // coalesced to one outstanding ticket. See WebSocketWakeup.swift.
        let (wakeups, continuation) = AsyncStream.makeStream(
            of: WebSocketWakeup.self, bufferingPolicy: .unbounded
        )
        let intake = BoundedByteChannel(
            highWatermark: limits.maxQueuedInboundBytes,
            lowWatermark: limits.maxQueuedInboundBytes / 2,
            maxQueuedChunks: limits.maxQueuedInboundChunks,
            coalescingBelow: 4 * 1_024,
            taskProvider: taskProvider
        )
        let broadcasts = WebSocketBroadcastMailbox(
            capacity: limits.maxQueuedBroadcasts,
            maxBytes: limits.maxQueuedBroadcastBytes
        )
        // Lifecycle hook: the upgrade is complete — let the handler speak first (a greeting/hello),
        // before any peer frame or broadcast is delivered.
        for action in await handler.onOpen() { engine.apply(action) }
        let greeting = engine.outboundBytes()
        if !greeting.isEmpty, (try? await connection.send(greeting)) == nil {
            await handler.onClose()
            await connection.close()
            return
        }
        // Hub (Phase 2.7): register this connection's broadcast sink and auto-subscribe it to the topic,
        // so a published message arrives as a `.broadcast` wakeup, applied to the engine below.
        var token: UInt64?
        if let hub, let topic {
            token = joinHub(
                hub,
                topic: topic,
                broadcasts: broadcasts,
                continuation: continuation
            )
            guard token != nil else {
                // The hub is at a bounded budget (audit F16). A connection that cannot be subscribed
                // would sit on a hub-backed route hearing nothing at all, so say so instead: 1013 Try
                // Again Later — a capacity refusal, not a fault (RFC 6455 §7.4.1).
                engine.apply(.close(.tryAgainLater, reason: "broadcast hub at capacity"))
                _ = try? await connection.send(engine.outboundBytes())
                await connection.close()
                await handler.onClose()  // exactly once, as on every other ending
                return
            }
        }
        // Reader: reuse the shared bounded-intake pump (carryover + inbound bytes, timed on both
        // socket receive and channel handoff).
        let reader = taskProvider.task { [self] in
            await pumpInboundBytes(
                connection,
                deadline: deadline,
                initialBytes: carryover,
                into: intake,
                readTimeout: limits.keepAliveTimeout,
                handoffTimeout: limits.idleTimeout
            ) {
                continuation.yield(.inboundReady)
            }
        }
        await pumpWebSocket(
            wakeups,
            intake: intake,
            broadcasts: broadcasts,
            engine: &engine,
            handler: handler,
            connection: connection
        )
        reader.cancel()
        await intake.abandon()  // unblocks a reader parked in `send` so the task actually exits
        continuation.finish()
        if let hub, let token { hub.remove(token) }
        await connection.close()
        // Lifecycle hook: the session is over — every ending funnels through here exactly once
        // (clean Close handshake, abrupt EOF, idle timeout, send failure).
        await handler.onClose()
    }

    /// Registers this connection's broadcast sink with `hub` and auto-subscribes it to `topic`.
    ///
    /// - Returns: the hub token, or `nil` when either step was refused. The hub bounds subscriber,
    ///   topic and per-connection cardinality and *reports* a refusal rather than swallowing it (audit
    ///   F16, CWE-770); a connection admitted to a hub-backed route but not to its topic would sit
    ///   there hearing nothing, which is exactly the silent failure the bound exists to avoid.
    ///
    /// A registration whose subscription is then refused is undone before returning, so a refusal
    /// never leaks a sink into the hub's subscriber budget — leaking there would let repeated refused
    /// upgrades exhaust the very bound that produced the refusal.
    private func joinHub(
        _ hub: WebSocketHub,
        topic: String,
        broadcasts: WebSocketBroadcastMailbox,
        continuation: AsyncStream<WebSocketWakeup>.Continuation
    ) -> UInt64? {
        // The `deposit` outcome is the inspected result the audit requires: an evicted broadcast is
        // counted, and the pump turns a non-zero count into a 1008 close rather than silently serving
        // the peer an incomplete view of the topic.
        let sink: WebSocketHub.Sink = { message in
            broadcasts.deposit(message) { continuation.yield(.broadcastReady) }
        }
        guard let token = hub.register(sink) else {
            return nil
        }
        guard hub.subscribe(token, to: topic).isAdmitted else {
            hub.remove(token)
            return nil
        }
        return token
    }

    /// Consumes the wakeup stream: receive → events → handler actions, or a hub broadcast → send; flushes
    /// after each, stopping on a queued Close, the reader closing, or a send failure (RFC 6455 §6).
    private func pumpWebSocket(
        _ wakeups: AsyncStream<WebSocketWakeup>,
        intake: BoundedByteChannel,
        broadcasts: WebSocketBroadcastMailbox,
        engine: inout WebSocketConnection,
        handler: any WebSocketHandler,
        connection: any TransportConnection
    ) async {
        for await wakeup in wakeups {
            let ended =
                switch wakeup {
                    case .inboundReady:
                        await applyInbound(intake, engine: &engine, handler: handler)
                    case .broadcastReady:
                        applyBroadcasts(broadcasts, engine: &engine)
                }
            let outbound = engine.outboundBytes()
            if !outbound.isEmpty, (try? await connection.send(outbound)) == nil {
                return
            }
            if ended || engine.isClosing {
                return
            }
        }
    }

    /// Takes the one chunk this ticket accounts for and drives it through the engine and handler.
    ///
    /// The matching ``BoundedByteChannel/next()`` cannot suspend: the reader yields exactly one ticket
    /// per queued item, so an item is always already there.
    ///
    /// - Returns: whether the session has ended (a protocol violation left a queued Close, or the
    ///   producer reached EOF / was abandoned).
    private func applyInbound(
        _ intake: BoundedByteChannel,
        engine: inout WebSocketConnection,
        handler: any WebSocketHandler
    ) async -> Bool {
        switch await intake.next() {
            case .chunk(let bytes):
                do {
                    for event in try engine.receive(bytes) {
                        for action in await handler.handle(event) { engine.apply(action) }
                    }
                }
                catch {
                    return true  // the engine queued a Close; the caller flushes it, then stops
                }
                return false
            case .finished, .aborted:
                return true
        }
    }

    /// Drains every queued broadcast into the engine, closing the session if any were evicted.
    ///
    /// A connection that could not keep up is closed with `1008` (RFC 6455 §7.4.1) rather than left
    /// with a silent hole in its view of the topic — the explicit disconnect half of the bounded
    /// drop policy.
    private func applyBroadcasts(
        _ broadcasts: WebSocketBroadcastMailbox,
        engine: inout WebSocketConnection
    ) -> Bool {
        for message in broadcasts.drain() {
            switch message {
                case .text(let string):
                    engine.apply(.sendText(string))
                case .binary(let bytes):
                    engine.apply(.sendBinary(bytes))
            }
        }
        guard broadcasts.droppedCount > 0 else {
            return false
        }
        engine.apply(.close(.policyViolation, reason: "broadcast backlog exceeded"))
        return true
    }

    // MARK: WebSocket over HTTP/2 (RFC 8441 / RFC 9220)

    /// Dispatches a tunnel event from the HTTP/2 engine for a WebSocket-over-HTTP/2 stream: accept or
    /// refuse an Extended CONNECT (RFC 8441 §4), relay tunnel DATA to its pump, or tell it the peer
    /// ended the tunnel.
    ///
    /// Every ENGINE mutation (`acceptTunnel` / the refusal's `respond` here; `sendTunnelData` /
    /// `closeTunnel` later, when the consumer processes this tunnel's `.tunnelOutbound` /
    /// `.tunnelEnded` wakeup) stays on the consumer. The pump task only ever touches its OWN per-tunnel
    /// WebSocket engine and the route handler, reporting back through `continuation`, so a slow
    /// WebSocket-over-h2 handler no longer head-of-line-blocks any other stream multiplexed on this
    /// connection (this path was not covered by the existing FIX #3, which only dispatched
    /// buffered-request handlers).
    ///
    /// The pump task is registered in ``HTTP2StreamTasks`` on dispatch — the consumer's EOF drain reads
    /// that table to know whether a tunnel might still have in-flight work worth letting finish before
    /// the connection actually closes, a peer RST_STREAM cancels through it, and connection teardown
    /// joins on it.
    ///
    /// The switch is EXHAUSTIVE over `HTTP2Connection.Event` for the same reason ``handleHTTP2Event``'s
    /// is: it used to end in `default:`, and a `default:` is what let `.streamReset` be routed here
    /// silently (audit finding 6).
    func handleHTTP2Tunnel(
        _ event: HTTP2Connection.Event,
        connection: (any TransportConnection)? = nil,
        state: inout HTTP2ConnectionState,
        into continuation: any HTTP2WakeupSink
    ) async {
        switch event {
            case .extendedConnect(let streamID, let request, let proto):
                // The plan this stream's HEADERS filed, not the live snapshot: see
                // ``resolveHTTP2Tunnel(_:protocol:following:)`` (audit R5-SEC1b).
                let plan = state.plans.plan(for: streamID)
                switch resolveHTTP2Tunnel(request, protocol: proto, following: plan) {
                    case .failure(.noRoute):
                        if proto == "websocket",
                            let tunnelResponder = plan?.snapshot.tunnelResponder,
                            tunnelResponder.supportsWebSocketTunneling
                        {
                            let (sanitized, context): (HTTPRequest, RequestContext) =
                                if let connection {
                                    RequestContext.ingress(
                                        request,
                                        over: connection,
                                        matching: nil
                                    )
                                }
                                else {
                                    (request, RequestContext())
                                }
                            startHTTP2ProxyTunnel(
                                streamID,
                                request: sanitized,
                                context: context,
                                tunnelResponder: tunnelResponder,
                                state: &state,
                                into: continuation
                            )
                        }
                        else {
                            await refuseHTTP2Tunnel(streamID, .noRoute, state: &state)
                        }
                    case .failure(let refusal):
                        await refuseHTTP2Tunnel(streamID, refusal, state: &state)
                    case .success(let handler):
                        acceptHTTP2Tunnel(
                            streamID,
                            request: request,
                            handler: handler,
                            state: &state,
                            into: continuation
                        )
                }
            case .tunnelData(let streamID, let bytes):
                await pushHTTP2TunnelData(streamID, bytes: bytes, state: &state)
            case .tunnelClosed(let streamID):
                // Exactly-once: only a tunnel still tracked is ended here (a self-closed removal — see
                // `.tunnelEnded` in HTTPServer+HTTP2Wakeups.swift — has already removed it). `finish()`
                // rather than `abandon()`, so frames already in flight are still delivered before the
                // pump sees the end. The pump reports back via `.tunnelEnded`, so `state.tasks` (not
                // this map) is what the EOF drain check waits on.
                if let tunnel = state.webSockets.removeValue(forKey: streamID) {
                    await tunnel.channel.finish()
                }
            case .request, .requestHead, .requestBodyChunk, .requestEnd, .streamReset:
                // Routed by `handleHTTP2Event`; listed so a new event cannot land here silently.
                break
        }
    }

    /// Resolves the WebSocket handler an Extended CONNECT asks for, or why it cannot be served.
    ///
    /// Every denial is a VALUE rather than an early return, which is the whole point: the caller
    /// cannot reach the accept path without one, and cannot discard one without answering it. Before
    /// this, each denial was a `guard … else { return }` and the peer got silence (R5-P0e).
    ///
    /// The handler comes from `plan` — the ``DispatchPlan`` this stream's HEADERS filed — and never
    /// from the live snapshot (audit R5-SEC1b). An HTTP/2 connection outlives many
    /// ``reloadResponder(_:)`` calls, and an Extended CONNECT resolves in two moments: the engine
    /// decodes the HEADERS (filing the plan, `HTTPServer+HTTP2.swift`'s `resolveRoute`) and the
    /// consumer accepts the tunnel an arbitrary interval later. Reading the mutex again in the second
    /// moment let a reload landing between them hand the upgrade a *different* generation's handler
    /// than the one whose table admitted the request — the 2026-07-31 audit's finding 12, surviving on
    /// the one path that skipped the plan.
    ///
    /// The plan's own ``DispatchPlan/match`` is deliberately NOT reused: `resolveRoute` resolves every
    /// head with `isUpgrade: false`, so it never carries the WebSocket route. What is reused is the
    /// plan's ``ResponderSnapshot`` — the generation — and the table walk is redone against *that*
    /// snapshot's resolver with `isUpgrade: true`. One generation, the right table.
    private func resolveHTTP2Tunnel(
        _ request: HTTPRequest,
        protocol proto: String,
        following plan: DispatchPlan?
    ) -> Result<any WebSocketHandler, HTTP2TunnelRefusal> {
        guard proto == "websocket" else {
            return .failure(.unsupportedProtocol)
        }
        // Refused, not silently re-resolved against `currentSnapshot`: a fallback is precisely the bug
        // (R5-SEC1b). Every real path files one — the engine calls `resolveRoute` when the HEADERS
        // decode, before it emits `.extendedConnect` (HTTP2Connection+Headers.swift) — so this is a
        // fail-closed answer to an impossible state, not a routine branch.
        guard let plan else {
            return .failure(.unresolvedPlan)
        }
        guard
            let handler = plan.snapshot.resolver?
                .match(method: request.method, path: request.path, isUpgrade: true)?
                .route.webSocketHandler
        else {
            return .failure(.noRoute)
        }
        guard handler.shouldUpgrade(request) else {
            return .failure(.declined)
        }
        // Cross-site WebSocket hijacking defense (RFC 6455 §10.2, CWE-1385), same policy as the h1
        // path: the handshake is exempt from the Same-Origin Policy and CORS, so a disallowed Origin
        // is refused before any tunnel exists.
        guard handler.isOriginAllowed(request.headerFields[.origin]) else {
            return .failure(.forbiddenOrigin)
        }
        return .success(handler)
    }

    /// Answers a denied Extended CONNECT and retires its stream (RFC 9113 §8.1 / RFC 8441 §5).
    ///
    /// A complete response — HEADERS with END_STREAM — then RST_STREAM with NO_ERROR, which §8.1 names
    /// exactly: "a server MAY request that the client abort transmission of a request without error by
    /// sending a RST_STREAM with an error code of NO_ERROR after sending a complete response". A
    /// refused CONNECT is that case — the answer does not depend on the tunnel bytes the peer has not
    /// sent — and §8.1 also says clients MUST NOT discard the response because of it, so the peer
    /// learns the status rather than merely that the stream went away. NO_ERROR rather than RFC 8441
    /// §5's CANCEL because nothing was cancelled: the request was answered.
    ///
    /// Routed through ``endHTTP2Stream(_:resettingWith:state:)`` rather than resetting here, so a
    /// refusal retires by the same path as every other stream ending and cannot skip a step. It is
    /// also what charges the reset against the abuse budget, which matters: a flood of bogus Extended
    /// CONNECTs is unbounded server work the peer never has to acknowledge otherwise (CVE-2023-44487 /
    /// CVE-2025-8671), and it is the same convention the concurrency-cap refusal already follows.
    private func refuseHTTP2Tunnel(
        _ streamID: HTTP2StreamID,
        _ refusal: HTTP2TunnelRefusal,
        state: inout HTTP2ConnectionState
    ) async {
        try? state.engine.respond(to: streamID, HTTPResponse(status: refusal.status))
        await endHTTP2Stream(streamID, resettingWith: .noError, state: &state)
    }

    /// Accepts an Extended CONNECT and starts this tunnel's dedicated pump (RFC 8441 §5).
    private func acceptHTTP2Tunnel(
        _ streamID: HTTP2StreamID,
        request: HTTPRequest,
        handler: any WebSocketHandler,
        state: inout HTTP2ConnectionState,
        into continuation: any HTTP2WakeupSink
    ) {
        // Negotiate permessage-deflate over the RFC 8441 tunnel: echo it on the 200 and enable it on
        // the engine when the Extended CONNECT offered it (RFC 7692 §5.1 / RFC 9220).
        let permessageDeflate = WebSocketHandshake.negotiatePermessageDeflate(
            request.headerFields, preferNoContextTakeover: true
        )
        try? state.engine.acceptTunnel(  // 200, no END_STREAM (RFC 8441 §5)
            streamID,
            secWebSocketExtensions: permessageDeflate?.headerValue
        )
        // Consumption-gated, exactly like a streaming-route body (audit F2): the peer may run at most
        // one `streamReceiveWindow` ahead of this tunnel's handler, and the window re-opens only as the
        // pump reports what it has processed.
        let (channel, signal) = registerHTTP2TunnelChannel(
            streamID,
            state: &state,
            into: continuation
        )
        // As on the request paths: an unstructured task so a peer RST_STREAM can stop a pump parked
        // inside the route's handler — somewhere abandoning the channel cannot reach (audit F6) — and
        // ``HTTP2StreamTasks/shutdown()`` owns the join (R5-P0d).
        let work = taskProvider.task { [self] in
            await runHTTP2Tunnel(
                streamID: streamID,
                handler: handler,
                permessageDeflate: permessageDeflate,
                channel: channel,
                signal: signal,
                into: continuation
            )
        }
        state.tasks.register(work, for: streamID)
    }

    /// Hands one decoded tunnel DATA chunk to its pump — never blocking the consumer (RFC 8441 §5).
    ///
    /// Same discipline as a streaming-route body chunk: `trySend`, because the consumer owns the engine
    /// and must stay free to process the WINDOW_UPDATE that unblocks the connection. A refusal ends the
    /// tunnel rather than dropping a frame — a WebSocket stream is a resumable parser, so a dropped
    /// chunk would desynchronize framing rather than merely lose data (RFC 6455 §5).
    private func pushHTTP2TunnelData(
        _ streamID: HTTP2StreamID,
        bytes: [UInt8],
        state: inout HTTP2ConnectionState
    ) async {
        guard let tunnel = state.webSockets[streamID] else {
            return  // already closed or reset out from under this chunk
        }
        guard await tunnel.channel.trySend(bytes) != .refused else {
            await endHTTP2Stream(streamID, resettingWith: .flowControlError, state: &state)
            return
        }
    }

    /// Pumps one WebSocket-over-HTTP/2 tunnel's whole lifetime (RFC 8441 §5 / RFC 6455 §6): its own
    /// sans-I/O ``WebSocketConnection`` and the route's ``WebSocketHandler`` live ONLY here, in this task,
    /// for as long as the tunnel is open — never touched by the consumer — so this tunnel's traffic never
    /// races another stream's, and a permessage-deflate context-takeover window is never corrupted by
    /// out-of-order completion (the hazard of instead dispatching each tunnel DATA event to its own
    /// throwaway task: two such tasks could apply their handler's actions — and so their compressor /
    /// decompressor state — out of arrival order).
    ///
    /// Exactly-once lifecycle hooks (RFC 6455 §7): `onOpen` before the first byte is processed; `onClose`
    /// exactly once, right here, as this function returns — for every ending, whether the local engine
    /// decided to close, the peer ended the tunnel, or the connection is tearing down (``
    /// BoundedByteChannel/next()`` is cancellation-aware and resumes `.aborted`, so a cancelled pump
    /// unwinds exactly like a normal completion). `.tunnelEnded` is likewise yielded UNCONDITIONALLY on
    /// every exit — including a cancelled one — so the consumer's `pendingTunnels` count (the EOF drain
    /// check) always reaches zero and the connection is never held open waiting on a pump task that has
    /// actually already finished.
    ///
    /// Consumption is reported AFTER the handler has been driven over the chunk, not when it is taken
    /// off the channel: that is what makes the peer's window track the handler's real progress rather
    /// than the pump's willingness to dequeue (audit F2).
    private func runHTTP2Tunnel(
        streamID: HTTP2StreamID,
        handler: any WebSocketHandler,
        permessageDeflate: PermessageDeflateParameters?,
        channel: BoundedByteChannel,
        signal: HTTP2ConsumptionSignal,
        into continuation: any HTTP2WakeupSink
    ) async {
        var socket = WebSocketConnection(
            // Frame cap = message cap, as on the h1 path (a frame cannot exceed its message).
            maxFrameSize: limits.effectiveWebSocketMessageSize,
            maxMessageSize: limits.effectiveWebSocketMessageSize,
            permessageDeflate: permessageDeflate
        )
        // Lifecycle hook: the tunnel is open — let the handler speak first.
        for action in await handler.onOpen() { socket.apply(action) }
        let greeting = socket.outboundBytes()
        if !greeting.isEmpty { continuation.enqueue(.tunnelOutbound(streamID, greeting)) }

        while case .chunk(let bytes) = await channel.next() {
            // A violation leaves a queued Close and sets `isClosing`; handled below.
            let events = (try? socket.receive(bytes)) ?? []
            for event in events {
                for action in await handler.handle(event) { socket.apply(action) }
            }
            let outbound = socket.outboundBytes()
            if !outbound.isEmpty { continuation.enqueue(.tunnelOutbound(streamID, outbound)) }
            // The handler has now seen everything in this chunk, so the octets are genuinely consumed
            // and the peer may be given that much window back (RFC 9113 §6.9).
            signal.record(bytes.count)
            if socket.isClosing {
                break
            }
        }
        await handler.onClose()  // lifecycle hook — the session is over, exactly once
        continuation.enqueue(.tunnelEnded(streamID))
    }
}
