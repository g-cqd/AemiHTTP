//
//  PipelineIntrospectable.swift
//  HTTPServer
//
//  Shared compiled-pipeline forwarding protocol adopted by ``MiddlewareChain`` and
//  ``LayeredResponder`` so `respond`, `match`, and `hasWebSocketRoutes` live in one place.
//

public import HTTPCore

/// Internal protocol exposing a responder's flattened ``CompiledPipeline`` and providing the
/// shared ``HTTPResponder`` / ``RouteResolver`` forwarding implementations.
@usableFromInline
protocol PipelineIntrospectable: HTTPResponder, RouteResolver {
    var compiledPipeline: CompiledPipeline { get }
}

extension PipelineIntrospectable {
    /// Runs the request through the flattened pipeline.
    public func respond(
        to request: HTTPRequest,
        body: RequestBody,
        context: RequestContext
    ) async -> ServerResponse {
        await compiledPipeline.respond(to: request, body: body, context: context)
    }

    /// Forwards head-time route matching directly to the cached innermost router in O(1).
    public func match(method: HTTPMethod, path: String, isUpgrade: Bool) -> RouteMatch? {
        compiledPipeline.match(method: method, path: path, isUpgrade: isUpgrade)
    }

    /// Whether the innermost router declares any WebSocket route.
    public var hasWebSocketRoutes: Bool {
        compiledPipeline.hasWebSocketRoutes
    }
}
