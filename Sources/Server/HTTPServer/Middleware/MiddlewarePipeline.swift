//
//  MiddlewarePipeline.swift
//  HTTPServer
//
//  Compile-time strongly-typed middleware composition using Swift parameter packs. Unlike
//  `MiddlewareChain([any HTTPMiddleware])`, every layer's concrete type is known to the optimizer
//  so the full stack specializes without existential boxing or runtime witness dispatch.
//

public import HTTPCore

/// Composes one concrete ``HTTPMiddleware`` directly around one concrete ``HTTPResponder``,
/// preserving full static typing and ``RouteResolver`` forwarding.
public struct LayeredResponder<Layer: HTTPMiddleware, Next: HTTPResponder>: HTTPResponder,
    RouteResolver
{
    @usableFromInline
    let layer: Layer
    @usableFromInline
    let next: Next
    private let resolver: (any RouteResolver)?

    /// Wraps `next` with `layer`.
    public init(_ layer: Layer, wrapping next: Next) {
        self.layer = layer
        self.next = next
        self.resolver = next as? (any RouteResolver)
    }

    /// Runs `layer` around `next`.
    @inlinable
    public func respond(
        to request: HTTPRequest,
        body: RequestBody,
        context: RequestContext
    ) async -> ServerResponse {
        await layer.respond(to: request, body: body, context: context, next: next)
    }

    /// Forwards head-time route matching directly to the resolved inner router.
    public func match(method: HTTPMethod, path: String, isUpgrade: Bool) -> RouteMatch? {
        resolver?.match(method: method, path: path, isUpgrade: isUpgrade)
    }

    /// Whether the wrapped responder declares any WebSocket route.
    public var hasWebSocketRoutes: Bool {
        resolver?.hasWebSocketRoutes ?? false
    }
}

extension HTTPResponder {
    /// Statically wraps `self` with `middleware` without type-erasing either side.
    ///
    /// Chain calls outward-in for a fully specialized, zero-existential middleware stack:
    /// ```swift
    /// let app = router
    ///     .layered(with: CompressionMiddleware())
    ///     .layered(with: SecurityHeadersMiddleware())
    ///     .layered(with: DateHeaderMiddleware())
    /// ```
    public func layered<M: HTTPMiddleware>(with middleware: M) -> LayeredResponder<M, Self> {
        LayeredResponder(middleware, wrapping: self)
    }
}
