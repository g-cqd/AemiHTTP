//
//  ResponseDecoratingMiddleware.swift
//  HTTPServer
//
//  Optional fast-path protocol for response-only synchronous middlewares.
//

public import HTTPCore

/// Optional fast path for response-decorating ``HTTPMiddleware``s that never modify the request,
/// never short-circuit, and never suspend.
///
/// Conforming provides a default ``HTTPMiddleware/respond(to:body:context:next:)`` implementation
/// and lets ``CompiledStage`` run the decoration inline with zero async frames.
public protocol ResponseDecoratingMiddleware: HTTPMiddleware {
    /// Decorates or replaces `response` synchronously after the inner chain completes.
    func decorateResponse(
        _ response: inout ServerResponse,
        request: HTTPRequest,
        context: RequestContext
    )
}

extension ResponseDecoratingMiddleware {
    /// Default ``HTTPMiddleware`` entry point delegating to `next` and running `decorateResponse`.
    public func respond(
        to request: HTTPRequest,
        body: RequestBody,
        context: RequestContext,
        next: any HTTPResponder
    ) async -> ServerResponse {
        var response = await next.respond(to: request, body: body, context: context)
        decorateResponse(&response, request: request, context: context)
        return response
    }
}
