//
//  ServerDefinition.swift
//  HTTPServer
//
//  Compiles a declarative ``ServerDefinitionBuilder`` tree — including async-resolved fragments —
//  into an immutable ``MiddlewareChain`` + ``Router`` ready for `HTTPServer` or hot reload.
//

/// A compiled declarative HTTP application produced from ``ServerDefinitionBuilder``.
public struct ServerDefinition: Sendable {
    /// Ordered middleware layers (first outermost).
    public let middleware: [any HTTPMiddleware]
    /// Ordered route table.
    public let routes: [Route]

    /// Compiles into a ready-to-serve ``MiddlewareChain`` terminating at ``Router``.
    public var responder: MiddlewareChain {
        let router = Router { routes }
        return MiddlewareChain(middleware, terminatingAt: router)
    }

    /// Synchronously builds a definition from non-async ``ServerNode`` declarations.
    public init(@ServerDefinitionBuilder _ build: () -> [ServerNode]) {
        var collectedMiddleware: [any HTTPMiddleware] = []
        var collectedRoutes: [Route] = []
        for node in build() {
            Self.collectSync(node, middleware: &collectedMiddleware, routes: &collectedRoutes)
        }
        self.middleware = collectedMiddleware
        self.routes = collectedRoutes
    }

    /// Asynchronously resolves all ``ServerNode/resolve(_:)`` fragments and compiles the definition.
    public static func resolve(
        @ServerDefinitionBuilder _ build: () -> [ServerNode]
    ) async throws -> Self {
        var collectedMiddleware: [any HTTPMiddleware] = []
        var collectedRoutes: [Route] = []
        try await collectAsync(
            build(), middleware: &collectedMiddleware, routes: &collectedRoutes
        )
        return Self(middleware: collectedMiddleware, routes: collectedRoutes)
    }

    private init(middleware: [any HTTPMiddleware], routes: [Route]) {
        self.middleware = middleware
        self.routes = routes
    }

    private static func collectSync(
        _ node: ServerNode,
        middleware: inout [any HTTPMiddleware],
        routes: inout [Route]
    ) {
        switch node {
            case .route(let route):
                routes.append(route)
            case .routes(let list):
                routes.append(contentsOf: list)
            case .middleware(let layer):
                middleware.append(layer)
            case .middlewares(let layers):
                middleware.append(contentsOf: layers)
            case .async:
                break  // async nodes require ServerDefinition.resolve
        }
    }

    private static func collectAsync(
        _ nodes: [ServerNode],
        middleware: inout [any HTTPMiddleware],
        routes: inout [Route]
    ) async throws {
        for node in nodes {
            switch node {
                case .route(let route):
                    routes.append(route)
                case .routes(let list):
                    routes.append(contentsOf: list)
                case .middleware(let layer):
                    middleware.append(layer)
                case .middlewares(let layers):
                    middleware.append(contentsOf: layers)
                case .async(let factory):
                    let resolved = try await factory()
                    try await collectAsync(resolved, middleware: &middleware, routes: &routes)
            }
        }
    }
}
