//
//  HTTPServer+WebSocketTunnel.swift
//  HTTPServer
//
//  ADR 0020: bidirectional raw-byte splicing for proxied WebSocket tunnels on both HTTP/1.1
//  (`Upgrade: websocket`) and HTTP/2 (`RFC 8441 Extended CONNECT`).
//

internal import HTTP1
internal import HTTP2
internal import HTTPConcurrency
internal import HTTPCore
internal import HTTPTransport
internal import WebSocket

extension HTTPServer {
    /// Checks whether `request` is an HTTP/1.1 `Upgrade: websocket` handled by a declared route or
    /// by `plan.snapshot.tunnelResponder`; returns `true` if handled (ending the keep-alive loop).
    func tryHandleHTTP1WebSocket(
        _ connection: any TransportConnection,
        deadline: IdleDeadline,
        request: HTTPRequest,
        context: RequestContext,
        plan: DispatchPlan,
        pendingOutput: inout [UInt8],
        carryover: @autoclosure () -> [UInt8]
    ) async -> Bool {
        guard Self.isWebSocketUpgrade(request) else {
            return false
        }
        if let matched = plan.snapshot.resolver?
            .match(method: request.method, path: request.path, isUpgrade: true),
            let handler = matched.route.webSocketHandler,
            handler.shouldUpgrade(request)
        {
            if await flushPendingOutput(&pendingOutput, on: connection, deadline: deadline) {
                await serveWebSocket(
                    connection,
                    deadline: deadline,
                    request: request,
                    handler: handler,
                    hub: matched.route.webSocketHub,
                    topic: matched.route.webSocketTopic,
                    carryover: carryover()
                )
            }
            return true
        }
        if let tunnelResponder = plan.snapshot.tunnelResponder,
            tunnelResponder.supportsWebSocketTunneling
        {
            if await flushPendingOutput(&pendingOutput, on: connection, deadline: deadline) {
                await serveWebSocketTunnel(
                    connection,
                    deadline: deadline,
                    request: request,
                    context: context,
                    tunnelResponder: tunnelResponder,
                    carryover: carryover()
                )
            }
            return true
        }
        return false
    }

    /// Serves an HTTP/1.1 `Upgrade: websocket` request by opening a raw byte tunnel through
    /// `tunnelResponder`, forwarding the `101` (or rejection), and splicing both directions until
    /// either side closes or errors.
    func serveWebSocketTunnel(
        _ connection: any TransportConnection,
        deadline: IdleDeadline,
        request: HTTPRequest,
        context: RequestContext,
        tunnelResponder: any WebSocketTunnelResponder,
        carryover: [UInt8]
    ) async {
        let outcome = await tunnelResponder.openWebSocketTunnel(
            for: request,
            context: context,
            isExtendedConnect: false
        )
        let session: WebSocketTunnelSession
        switch outcome {
            case .rejected(let rejection):
                let bytes = ResponseSerializer.serialize(rejection.head, body: rejection.body)
                _ = try? await connection.send(bytes)
                return
            case .opened(let opened):
                session = opened
        }

        let upgradeHead = ResponseSerializer.serialize(session.response)
        guard (try? await connection.send(upgradeHead)) != nil else {
            await session.close()
            await connection.close()
            return
        }

        let readSize = max(16 * 1_024, limits.maxQueuedInboundBytes / 8)
        let idleWindow = limits.keepAliveTimeout
        await withTaskGroup(of: Void.self) { group in
            group.addTask {
                await Self.pumpDownstreamToUpstream(
                    connection: connection,
                    deadline: deadline,
                    idleWindow: idleWindow,
                    readSize: readSize,
                    carryover: carryover,
                    writeToUpstream: session.writeToUpstream
                )
            }
            group.addTask {
                await Self.pumpUpstreamToDownstream(
                    connection: connection,
                    initialBytes: session.initialUpstreamBytes,
                    readFromUpstream: session.readFromUpstream
                )
            }
            _ = await group.next()
            group.cancelAll()
            await session.close()
            await connection.close()
        }
    }

    private static func pumpDownstreamToUpstream(
        connection: any TransportConnection,
        deadline: IdleDeadline,
        idleWindow: Duration,
        readSize: Int,
        carryover: [UInt8],
        writeToUpstream: @Sendable ([UInt8]) async throws -> Void
    ) async {
        if !carryover.isEmpty {
            guard (try? await writeToUpstream(carryover)) != nil else {
                return
            }
        }
        while !Task.isCancelled {
            deadline.arm(idleWindow)
            let chunk = try? await connection.receive(maxLength: readSize)
            deadline.disarm()
            guard let chunk, !chunk.isEmpty else {
                return
            }
            guard (try? await writeToUpstream(chunk)) != nil else {
                return
            }
        }
    }

    private static func pumpUpstreamToDownstream(
        connection: any TransportConnection,
        initialBytes: [UInt8],
        readFromUpstream: @Sendable () async throws -> [UInt8]?
    ) async {
        if !initialBytes.isEmpty {
            guard (try? await connection.send(initialBytes)) != nil else {
                return
            }
        }
        while !Task.isCancelled {
            guard let chunk = try? await readFromUpstream(), !chunk.isEmpty else {
                return
            }
            guard (try? await connection.send(chunk)) != nil else {
                return
            }
        }
    }

    /// Registers the consumption-gated DATA channel for an HTTP/2 Extended CONNECT stream.
    func registerHTTP2TunnelChannel(
        _ streamID: HTTP2StreamID,
        state: inout HTTP2ConnectionState,
        into continuation: any HTTP2WakeupSink
    ) -> (channel: BoundedByteChannel, signal: HTTP2ConsumptionSignal) {
        let channel = makeHTTP2GatedChannel()
        let signal = HTTP2ConsumptionSignal { continuation.enqueue(.consumed(streamID)) }
        state.consumption[streamID] = signal
        state.webSockets[streamID] = HTTP2WebSocketTunnel(channel: channel, signal: signal)
        return (channel, signal)
    }

    /// Starts an HTTP/2 RFC 8441 Extended CONNECT byte tunnel through `tunnelResponder`, keeping
    /// the upstream dial and bidirectional byte splice completely off the HTTP/2 consumer loop.
    func startHTTP2ProxyTunnel(
        _ streamID: HTTP2StreamID,
        request: HTTPRequest,
        context: RequestContext,
        tunnelResponder: any WebSocketTunnelResponder,
        state: inout HTTP2ConnectionState,
        into continuation: any HTTP2WakeupSink
    ) {
        let (channel, signal) = registerHTTP2TunnelChannel(
            streamID,
            state: &state,
            into: continuation
        )

        let work = taskProvider.task {
            let outcome = await tunnelResponder.openWebSocketTunnel(
                for: request,
                context: context,
                isExtendedConnect: true
            )
            switch outcome {
                case .rejected(let rejection):
                    continuation.enqueue(.tunnelRejected(streamID, rejection))
                case .opened(let session):
                    continuation.enqueue(.tunnelAccepted(streamID, session.response))
                    await Self.spliceHTTP2Tunnel(
                        streamID: streamID,
                        session: session,
                        channel: channel,
                        signal: signal,
                        into: continuation
                    )
            }
        }
        state.tasks.register(work, for: streamID)
    }

    /// Splices an accepted HTTP/2 Extended CONNECT stream's DATA channel with `session`, returning
    /// flow-control credit as chunks are written upstream and unconditionally ending the stream.
    private static func spliceHTTP2Tunnel(
        streamID: HTTP2StreamID,
        session: WebSocketTunnelSession,
        channel: BoundedByteChannel,
        signal: HTTP2ConsumptionSignal,
        into continuation: any HTTP2WakeupSink
    ) async {
        await withTaskGroup(of: Void.self) { group in
            group.addTask {
                while case .chunk(let bytes) = await channel.next() {
                    if !bytes.isEmpty {
                        guard (try? await session.writeToUpstream(bytes)) != nil else {
                            return
                        }
                        signal.record(bytes.count)
                    }
                }
            }
            group.addTask {
                if !session.initialUpstreamBytes.isEmpty {
                    continuation.enqueue(.tunnelOutbound(streamID, session.initialUpstreamBytes))
                }
                while !Task.isCancelled {
                    guard let chunk = try? await session.readFromUpstream(), !chunk.isEmpty else {
                        return
                    }
                    continuation.enqueue(.tunnelOutbound(streamID, chunk))
                }
            }
            _ = await group.next()
            group.cancelAll()
            await session.close()
        }
        continuation.enqueue(.tunnelEnded(streamID))
    }
}
