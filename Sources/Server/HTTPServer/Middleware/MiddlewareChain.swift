//
//  MiddlewareChain.swift
//  HTTPServer
//
//  The middleware abstraction (RFC 9110 — cross-cutting request/response processing). A middleware is
//  a transformer interposed in front of a final ``HTTPResponder``: it inspects or rewrites the
//  request, delegates to `next` (or short-circuits by not calling it), and inspects or rewrites the
//  response. Because both a middleware-wrapped responder and the application are just ``HTTPResponder``
//  values, a consumer can implement their own middleware, compose an ordered chain, and reorder or
//  replace entries — without the server knowing anything about it.
//

public import HTTPCore

/// An ``HTTPResponder`` that runs an ordered middleware chain around a final responder.
///
/// `MiddlewareChain([a, b, c], terminatingAt: app)` runs `a` outermost and `app` innermost. Reorder
/// or replace by editing the array; conform new behaviour by adopting ``HTTPMiddleware``.
public struct MiddlewareChain: HTTPResponder, RouteResolver {
    /// Holds the flat middleware array + terminal responder in one shared immutable box so advancing
    /// through the chain passes a tiny `(pipeline, index)` value rather than N nested existential
    /// `InterceptedResponder` wrappers.
    private final class Pipeline: Sendable {
        let middleware: [any HTTPMiddleware]
        let terminal: any HTTPResponder

        init(_ middleware: [any HTTPMiddleware], terminal: any HTTPResponder) {
            self.middleware = middleware
            self.terminal = terminal
        }

        deinit {
            // No teardown beyond ARC.
        }
    }

    private struct Step: HTTPResponder {
        let pipeline: Pipeline
        let index: Int

        func respond(
            to request: HTTPRequest,
            body: RequestBody,
            context: RequestContext
        ) async -> ServerResponse {
            if index < pipeline.middleware.count {
                let next = Self(pipeline: pipeline, index: index &+ 1)
                return await pipeline.middleware[index]
                    .respond(
                        to: request, body: body, context: context, next: next
                    )
            }
            return await pipeline.terminal.respond(to: request, body: body, context: context)
        }
    }

    private let pipeline: Pipeline

    /// The ``RouteResolver`` face of `terminal`, resolved once at construction.
    ///
    /// Not per `match`: an existential downcast is a runtime conformance lookup, and `match` runs on
    /// every request head.
    private let resolver: (any RouteResolver)?

    /// Composes `middleware` (first outermost) around the `responder` that terminates the chain.
    public init(_ middleware: [any HTTPMiddleware], terminatingAt responder: any HTTPResponder) {
        self.pipeline = Pipeline(middleware, terminal: responder)
        self.resolver = responder as? (any RouteResolver)
    }

    /// Runs the request through the chain.
    public func respond(
        to request: HTTPRequest,
        body: RequestBody,
        context: RequestContext
    ) async -> ServerResponse {
        await Step(pipeline: pipeline, index: 0).respond(to: request, body: body, context: context)
    }

    /// Matches a route at the head by forwarding to the wrapped responder — a middleware chain around
    /// a ``Router`` stays resolvable, since middleware never changes which route matches.
    public func match(method: HTTPMethod, path: String, isUpgrade: Bool) -> RouteMatch? {
        resolver?.match(method: method, path: path, isUpgrade: isUpgrade)
    }

    /// Whether the wrapped responder declares any WebSocket route (RFC 8441 / RFC 9220 advertisement).
    public var hasWebSocketRoutes: Bool {
        resolver?.hasWebSocketRoutes ?? false
    }
}
