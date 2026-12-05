//
//  HTTPResponder+Middleware.swift
//  HTTPServer
//
//  The middleware abstraction (RFC 9110 — cross-cutting request/response processing). A middleware is
//  a transformer interposed in front of a final ``HTTPResponder``: it inspects or rewrites the
//  request, delegates to `next` (or short-circuits by not calling it), and inspects or rewrites the
//  response. Because both a middleware-wrapped responder and the application are just ``HTTPResponder``
//  values, a consumer can implement their own middleware, compose an ordered chain, and reorder or
//  replace entries — without the server knowing anything about it.
//

internal import HTTPCore

/// One link of a middleware chain: delegates flattening and execution to ``CompiledPipeline``.
private struct InterceptedResponder: PipelineIntrospectable {
    let compiledPipeline: CompiledPipeline

    init(middleware: any HTTPMiddleware, next: any HTTPResponder) {
        self.compiledPipeline = CompiledPipeline(
            prepending: [CompiledStage.compile(middleware)],
            to: next
        )
    }
}

extension HTTPResponder {
    /// This responder with `middleware` interposed in front of it (the middleware runs first).
    public func wrapped(by middleware: any HTTPMiddleware) -> any HTTPResponder {
        InterceptedResponder(middleware: middleware, next: self)
    }

    /// This responder wrapped by an ordered `middleware` chain — the first element is outermost (runs
    /// first on the request, last on the response).
    public func wrapped(by middleware: [any HTTPMiddleware]) -> any HTTPResponder {
        MiddlewareChain(middleware, terminatingAt: self)
    }
}
