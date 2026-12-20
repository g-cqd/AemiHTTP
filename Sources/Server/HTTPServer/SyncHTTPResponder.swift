//
//  SyncHTTPResponder.swift
//  HTTPServer
//
//  Opt-in synchronous refinement of ``HTTPResponder`` for handlers whose hot path completes without
//  suspending (in-process DB lookups, cached responses, JSON APIs).
//

public import HTTPCore

/// An opt-in synchronous refinement of ``HTTPResponder`` for zero-suspension, zero-copy-body
/// HTTP/1.1 handling under ``HandlerExecutionPolicy/inline``.
public protocol SyncHTTPResponder: HTTPResponder {
    /// Handles `request` synchronously with its buffered `body`, appending the response body bytes
    /// into `bodyBuffer` (which starts empty, with pooled capacity) and returning the response head.
    ///
    /// Return `nil` to fall back to the asynchronous ``HTTPResponder/respond(to:body:context:)``
    /// path (for example, for streamed responses or endpoints that need to `await`).
    func respondSync(
        to request: HTTPRequest,
        body: [UInt8],
        context: RequestContext,
        into bodyBuffer: inout [UInt8]
    ) -> SyncResponseHead?
}

extension SyncHTTPResponder {
    /// Default ``HTTPResponder`` implementation delegating to ``respondSync(to:body:context:into:)``.
    public func respond(
        to request: HTTPRequest,
        body: RequestBody,
        context: RequestContext
    ) async -> ServerResponse {
        let collected = await body.collect()
        var out: [UInt8] = []
        if let sync = respondSync(to: request, body: collected, context: context, into: &out) {
            return ServerResponse(sync.head, body: out, informational: sync.informational)
        }
        return ServerResponse(HTTPResponse(status: .notImplemented))
    }
}
