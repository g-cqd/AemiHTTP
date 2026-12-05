//
//  CompiledPipeline.swift
//  HTTPServer
//
//  Shared compiled middleware pipeline value composed into both ``MiddlewareChain`` and
//  ``LayeredResponder`` (one place for flattening, execution, and O(1) ``RouteResolver`` forwarding).
//

internal import HTTPCore

/// Flattened middleware stage list + terminal responder + cached innermost ``RouteResolver``.
@usableFromInline
struct CompiledPipeline: Sendable {
    let stages: [CompiledStage]
    let terminal: any HTTPResponder
    let resolver: (any RouteResolver)?

    /// Builds a flattened pipeline prepending `outerStages` in front of `inner`.
    init(prepending outerStages: [CompiledStage], to inner: any HTTPResponder) {
        if let introspectable = inner as? any PipelineIntrospectable {
            let existing = introspectable.compiledPipeline
            self.stages = outerStages + existing.stages
            self.terminal = existing.terminal
            self.resolver = existing.resolver
        }
        else {
            self.stages = outerStages
            self.terminal = inner
            self.resolver = inner as? (any RouteResolver)
        }
    }

    /// Executes the compiled pipeline around `terminal`.
    func respond(
        to request: HTTPRequest,
        body: RequestBody,
        context: RequestContext
    ) async -> ServerResponse {
        await CompiledStage.execute(
            stages: stages,
            from: 0,
            terminal: terminal,
            request: request,
            body: body,
            context: context
        )
    }

    /// Forwards head-time route matching directly to the cached innermost router in O(1).
    func match(method: HTTPMethod, path: String, isUpgrade: Bool) -> RouteMatch? {
        resolver?.match(method: method, path: path, isUpgrade: isUpgrade)
    }

    /// Whether the innermost router declares any WebSocket route.
    var hasWebSocketRoutes: Bool {
        resolver?.hasWebSocketRoutes ?? false
    }
}
