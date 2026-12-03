//
//  HTTPServer+Pipelining.swift
//  HTTPServer
//
//  Buffered HTTP/1.1 response dispatch and pipelined write coalescing. When another pipelined
//  request is already buffered behind the current one, small buffered responses accumulate in a
//  per-connection `pendingOutput` buffer and flush in a single `write(2)` syscall when the pipeline
//  drains or reaches `pipelinedFlushThreshold` (64 KiB) — cutting pipelined syscalls by up to 16×
//  with zero latency overhead on non-pipelined exchanges.
//

internal import HTTP1
internal import HTTPCore
internal import HTTPTransport

extension HTTPServer where C.Duration == Duration {
    /// Byte ceiling above which coalesced pipelined responses flush immediately.
    static var pipelinedFlushThreshold: Int { 65_536 }

    /// Writes a buffered HTTP/1.1 response, coalescing into `pendingOutput` whenever another
    /// pipelined request is already waiting in the read buffer.
    func writeBufferedResponse(
        _ head: HTTPResponse,
        body: [UInt8],
        omitBody: Bool,
        keepAlive: Bool,
        hasMoreBuffered: Bool,
        on connection: any TransportConnection,
        deadline: IdleDeadline,
        responseBuffer: inout [UInt8],
        pendingOutput: inout [UInt8]
    ) async -> Bool {
        if hasMoreBuffered || !pendingOutput.isEmpty {
            let sendsBody = ResponseSerializer.appendHead(
                head,
                bodyLength: body.count,
                omitBody: omitBody,
                to: &pendingOutput
            )
            if sendsBody {
                pendingOutput.append(contentsOf: body)
            }
            if !hasMoreBuffered || pendingOutput.count >= Self.pipelinedFlushThreshold {
                guard await flushPendingOutput(&pendingOutput, on: connection, deadline: deadline)
                else {
                    return false
                }
            }
            return keepAlive
        }
        let sendsBody = ResponseSerializer.serializeHead(
            head,
            bodyLength: body.count,
            omitBody: omitBody,
            into: &responseBuffer
        )
        deadline.arm(deadlineKey(after: limits.idleTimeout))
        do {
            if sendsBody {
                try await connection.send(responseBuffer, body)
            }
            else {
                try await connection.send(responseBuffer)
            }
        }
        catch {
            deadline.disarm()
            return false
        }
        deadline.disarm()
        return keepAlive
    }

    /// Flushes any coalesced pipelined responses in one write, bounded by `idleTimeout`.
    func flushPendingOutput(
        _ pendingOutput: inout [UInt8],
        on connection: any TransportConnection,
        deadline: IdleDeadline
    ) async -> Bool {
        guard !pendingOutput.isEmpty else {
            return true
        }
        deadline.arm(deadlineKey(after: limits.idleTimeout))
        do {
            try await connection.send(pendingOutput)
        }
        catch {
            deadline.disarm()
            pendingOutput.removeAll(keepingCapacity: true)
            return false
        }
        deadline.disarm()
        pendingOutput.removeAll(keepingCapacity: true)
        return true
    }
}
