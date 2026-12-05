//
//  SyncGateMiddleware.swift
//  HTTPServer
//
//  Optional fast-path protocol for synchronous gating + response-decorating middlewares.
//

public import HTTPCore

/// Optional fast path for request-gating + response-decorating ``HTTPMiddleware``s (such as
/// ``CORSMiddleware``) that may short-circuit synchronously before `next` and decorate after `next`,
/// without suspending or allocating per-request closures.
public protocol SyncGateMiddleware: HTTPMiddleware {
    /// Inspects `request` synchronously; return a non-nil response to short-circuit immediately.
    func shortCircuitResponse(
        for request: HTTPRequest,
        context: RequestContext
    ) -> ServerResponse?

    /// Decorates `response` synchronously after the inner chain completes.
    func decorateResponse(
        _ response: inout ServerResponse,
        request: HTTPRequest,
        context: RequestContext
    )
}

extension SyncGateMiddleware {
    /// Default ``HTTPMiddleware`` entry point: short-circuits or delegates and decorates.
    public func respond(
        to request: HTTPRequest,
        body: RequestBody,
        context: RequestContext,
        next: any HTTPResponder
    ) async -> ServerResponse {
        if let shortCircuit = shortCircuitResponse(for: request, context: context) {
            return shortCircuit
        }
        var response = await next.respond(to: request, body: body, context: context)
        decorateResponse(&response, request: request, context: context)
        return response
    }
}
