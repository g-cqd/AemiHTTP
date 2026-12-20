//
//  HTTPServer+SyncDispatch.swift
//  HTTPServer
//
//  Synchronous HTTP/1.1 dispatch helper for ``SyncHTTPResponder`` under ``HandlerExecutionPolicy/inline``.
//

internal import HTTP1
internal import HTTPCore
internal import HTTPTransport

extension HTTPServer where C.Duration == Duration {
    /// Attempts synchronous dispatch into `syncBodyBuffer`; returns `nil` to fall back to async `respond`.
    func tryServeSync(
        _ syncResponder: any SyncHTTPResponder,
        request: HTTPRequest,
        body: [UInt8],
        version: HTTPVersion,
        context: RequestContext,
        hasMoreBuffered: Bool,
        on connection: any TransportConnection,
        deadline: IdleDeadline,
        responseBuffer: inout [UInt8],
        syncBodyBuffer: inout [UInt8],
        pendingOutput: inout [UInt8]
    ) async -> Bool? {
        syncBodyBuffer.removeAll(keepingCapacity: true)
        guard
            let syncResult = syncResponder.respondSync(
                to: request,
                body: body,
                context: context,
                into: &syncBodyBuffer
            )
        else {
            return nil
        }
        if !syncResult.informational.isEmpty, version.major == 1, version.minor >= 1 {
            guard await flushPendingOutput(&pendingOutput, on: connection, deadline: deadline)
            else {
                return false
            }
            for info in syncResult.informational
            where info.status.code >= 100 && info.status.code < 200 && info.status.code != 101 {
                let bytes = ResponseSerializer.serialize(info, body: [], omitBody: true)
                deadline.arm(deadlineKey(after: limits.idleTimeout))
                do {
                    try await connection.send(bytes)
                }
                catch {
                    deadline.disarm()
                    return false
                }
                deadline.disarm()
            }
        }
        var head = withAltSvc(syncResult.head)
        let draining = applyHTTP1Drain(to: &head)
        let keepAlive =
            !draining && !Self.shouldClose(version: version, request: request, response: head)
        return await writeBufferedResponse(
            head,
            body: syncBodyBuffer,
            omitBody: request.method == .head,
            keepAlive: keepAlive,
            hasMoreBuffered: keepAlive && hasMoreBuffered,
            on: connection,
            deadline: deadline,
            responseBuffer: &responseBuffer,
            pendingOutput: &pendingOutput
        )
    }
}
