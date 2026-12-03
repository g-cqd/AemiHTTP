//
//  ServerDefinitionBuilder.swift
//  HTTPServer
//
//  Swift result builder (SE-0289) for composing ``ServerNode`` trees with `if`, `if/else`,
//  `for` loops, arrays, and `Route` / `HTTPMiddleware` values seamlessly.
//

/// Result builder collecting ``ServerNode`` declarations into an ordered server definition.
@resultBuilder
public enum ServerDefinitionBuilder {
    /// Lifts a single ``ServerNode``.
    public static func buildExpression(_ node: ServerNode) -> [ServerNode] { [node] }

    /// Lifts an array of ``ServerNode``s.
    public static func buildExpression(_ nodes: [ServerNode]) -> [ServerNode] { nodes }

    /// Lifts a raw ``Route`` directly inside a ``ServerDefinition`` block.
    public static func buildExpression(_ route: Route) -> [ServerNode] { [.route(route)] }

    /// Lifts a ``RouteGroup`` directly inside a ``ServerDefinition`` block.
    public static func buildExpression(_ group: RouteGroup) -> [ServerNode] {
        [.routes(group.flattened)]
    }

    /// Lifts any ``HTTPMiddleware`` directly inside a ``ServerDefinition`` block.
    public static func buildExpression(_ middleware: any HTTPMiddleware) -> [ServerNode] {
        [.middleware(middleware)]
    }

    /// Concatenates block statements in order.
    public static func buildBlock(_ components: [ServerNode]...) -> [ServerNode] {
        Array(components.joined())
    }

    /// Flattens `for`-loop iterations.
    public static func buildArray(_ components: [[ServerNode]]) -> [ServerNode] {
        Array(components.joined())
    }

    /// Handles `if` without `else`.
    public static func buildOptional(_ component: [ServerNode]?) -> [ServerNode] {
        component ?? []
    }

    /// Handles the taken branch of `if/else` or `switch`.
    public static func buildEither(first component: [ServerNode]) -> [ServerNode] { component }

    /// Handles the alternate branch of `if/else` or `switch`.
    public static func buildEither(second component: [ServerNode]) -> [ServerNode] { component }
}
