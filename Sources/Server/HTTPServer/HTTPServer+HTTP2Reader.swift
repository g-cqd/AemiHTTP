//
//  HTTPServer+HTTP2Reader.swift
//  HTTPServer
//
//  The decoupled inbound byte reader shared by HTTP/2 (`runHTTP2Reader`) and WebSocket
//  (`serveWebSocket`): owns `connection.receive` for the connection's whole life, feeds a lossless
//  ``BoundedByteChannel``, and delivers one payload-free ticket per queued item.
//

internal import HTTPCore
internal import HTTPTransport

extension HTTPServer {
    /// Reads octets into `intake`, invoking `signalReady` once per queued item and once on EOF.
    ///
    /// Arms `deadline` around both the socket receive (`readTimeout`) and the channel handoff
    /// (`handoffTimeout`), so Slowloris peers and permanently wedged consumers are both bounded.
    func pumpInboundBytes(
        _ connection: any TransportConnection,
        deadline: IdleDeadline,
        initialBytes: [UInt8],
        into intake: BoundedByteChannel,
        readTimeout: Duration,
        handoffTimeout: Duration,
        signalReady: @Sendable () -> Void
    ) async {
        if !initialBytes.isEmpty, await intake.send(initialBytes) == .queued {
            signalReady()
        }
        while !Task.isCancelled {
            deadline.arm(coalescedDeadlineKey(after: readTimeout))
            let chunk = try? await connection.receive(maxLength: 16_384)
            deadline.disarm()
            guard let chunk, !chunk.isEmpty else {
                break  // EOF, idle timeout, or read failure
            }
            deadline.arm(coalescedDeadlineKey(after: handoffTimeout))
            let outcome = await intake.send(chunk)
            deadline.disarm()
            // Exactly one ticket per QUEUED item: a coalesced send extended an item whose ticket is
            // still outstanding, and a second ticket for it would park the consumer in `intake.next()`.
            if outcome == .queued {
                signalReady()
            }
        }
        await intake.finish()
        signalReady()  // the ticket that delivers the terminal item
    }

    /// HTTP/2 wrapper around `pumpInboundBytes`.
    func runHTTP2Reader(
        _ connection: any TransportConnection,
        deadline: IdleDeadline,
        initialBytes: [UInt8],
        into intake: BoundedByteChannel,
        signalling continuation: any HTTP2WakeupSink
    ) async {
        await pumpInboundBytes(
            connection,
            deadline: deadline,
            initialBytes: initialBytes,
            into: intake,
            readTimeout: limits.idleTimeout,
            handoffTimeout: limits.idleTimeout
        ) {
            continuation.enqueue(.inboundReady)
        }
    }
}
