//
//  Router.swift
//  HTTPServer
//
//  RFC 9110 — a path/method ``HTTPResponder`` built from a ``RouteBuilder`` table. The first route whose
//  pattern matches the request path runs (with its captured parameters); a path match on a different
//  method is `405 Method Not Allowed` (§15.5.6) carrying an `Allow` header, an `OPTIONS` to a known path
//  with no explicit handler is answered automatically with `204` + `Allow` (§9.3.7), and no match is
//  `404 Not Found` (§15.5.5). Matching is an allocation-light segment compare over the pre-parsed
//  patterns. Iterative; no recursion.
//
//  A `Router` is just an ``HTTPResponder``, so it drops straight into `HTTPServer(responder:)` and
//  composes with middleware via ``MiddlewareChain`` (or `router.wrapped(by:)`) like any other responder.
//

public import HTTPCore

/// A path/method router (RFC 9110): declare routes with ``RouteBuilder``, serve them as an
/// ``HTTPResponder``.
public struct Router: HTTPRouter {
    private struct StaticKey: Hashable, Sendable {
        let method: HTTPMethod
        let path: String
    }

    private struct StaticEntry: Sendable {
        let index: Int
        let metadata: ResolvedRoute
    }

    private let routes: [Route]

    /// O(1) lookup for literal routes that no earlier dynamic route can shadow for the same method.
    ///
    /// Preserves exact first-match registration order while skipping `pathComponents` allocation and
    /// linear scans for static endpoints (`/plaintext`, `/json`, `/health`, etc.).
    private let staticIndex: [StaticKey: StaticEntry]

    /// Whether any route declares a WebSocket handler (RFC 6455), precomputed once — drives the Extended
    /// CONNECT advertisement (RFC 8441 / RFC 9220).
    public let hasWebSocketRoutes: Bool

    /// This table's identity, so a ``RouteMatch`` it minted can be told apart from one another table
    /// did — the check that makes carrying a match forward to dispatch safe across a hot reload.
    let identity = RouterIdentity.mint()

    /// Builds a router from a ``RouteBuilder`` route table.
    public init(@RouteBuilder _ routes: () -> [Route]) {
        let table = routes()
        self.routes = table
        self.hasWebSocketRoutes = table.contains(where: \.isWebSocket)
        var staticMap: [StaticKey: StaticEntry] = [:]
        var dynamicMethods: Set<HTTPMethod> = []
        for index in table.indices {
            let route = table[index]
            let isLiteral = route.segments.allSatisfy { segment in
                if case .literal = segment {
                    return true
                }
                return false
            }
            if !isLiteral {
                dynamicMethods.insert(route.method)
                continue
            }
            guard !dynamicMethods.contains(route.method) else {
                continue  // an earlier dynamic route for this method could shadow this literal
            }
            let key = StaticKey(method: route.method, path: route.pattern)
            if staticMap[key] == nil {
                staticMap[key] = StaticEntry(index: index, metadata: Self.metadata(of: route))
            }
        }
        self.staticIndex = staticMap
    }

    /// Routes `request` to the first matching route, or an auto-`OPTIONS` / `405` / `404` (RFC 9110
    /// §9.3.7, §15.5).
    ///
    /// A `HEAD` is served by the matching `GET` route (the server omits the body, RFC 9110 §9.3.2).
    public func respond(
        to request: HTTPRequest,
        body: RequestBody,
        context: RequestContext
    ) async -> ServerResponse {
        // `OPTIONS *` is a server-wide capability query (RFC 9110 §9.3.7).
        if request.method == .options, request.path == "*" {
            return Self.allow(status: .noContent, methods: Self.serverMethods(routes))
        }
        // The server already matched this request's head against a table; if it was *this* table, for
        // *this* request, run the route it named instead of finding it again (audit CR-F19).
        if let route = adopted(context.route, for: request) {
            var context = context
            context.parameters = context.route?.parameters ?? RouteParameters()
            return await route.run(request, body, context)
        }
        let components = Self.pathComponents(of: request.path)
        // HEAD is GET without a body (RFC 9110 §9.3.2): match it against GET routes and let the server
        // strip the body, so a registered GET also answers HEAD instead of a spurious 405.
        let matchMethod: HTTPMethod = request.method == .head ? .get : request.method
        var pathMethods: Set<HTTPMethod> = []
        for route in routes {
            guard let parameters = route.match(components) else {
                continue
            }
            guard route.method == matchMethod else {
                pathMethods.insert(route.method)  // path matched, method did not
                continue
            }
            // Enrich the context the engine built (connection metadata, id) with this route's captures,
            // for the handler and any group middleware below it.
            var context = context
            context.parameters = parameters
            return await route.run(request, body, context)
        }
        return Self.unmatched(method: request.method, pathMethods: pathMethods)
    }

    /// The route `match` names, but only if this router can vouch for every part of that claim.
    ///
    /// Internal rather than private so the regression suite can ask the same question the dispatch path
    /// asks — "will this request cost a table walk?" — without restating the predicate and letting the
    /// two drift apart.
    ///
    /// Four conditions, and a failure of any one is a cache miss that falls back to a full scan — never
    /// a mis-dispatch:
    ///
    /// - the match carries a handle at all (a custom ``RouteResolver`` mints none, and neither does the
    ///   public ``RouteMatch`` initializer);
    /// - it came from *this* table (`origin`), so a hot reload between head and dispatch, or a nested
    ///   router handed an enclosing router's match, is rejected rather than indexed;
    /// - the index is still in range, which the identity check already implies but which must not be
    ///   *assumed*, because the consequence of being wrong is an out-of-bounds trap;
    /// - the request has not been rewritten underneath the match. A middleware between the server and
    ///   the router may legitimately change the method or the path, and the route that then matches is
    ///   not the one the head resolved.
    func adopted(_ match: RouteMatch?, for request: HTTPRequest) -> Route? {
        guard let match, let handle = match.handle,
            handle.origin == identity,
            handle.index < routes.count,
            handle.method == request.method,
            handle.path == request.path
        else {
            return nil
        }
        return routes[handle.index]
    }

    // MARK: Route matching (head-only)

    /// The route matching `method` + `path` — a head-only match that runs no handler — or `nil`.
    ///
    /// `isUpgrade` reads the table as a WebSocket handshake would: only routes carrying a handler are
    /// candidates, and the method is ignored, because an upgrade arrives under a method the route was
    /// not declared with (an h1 `GET` with `Upgrade: websocket`, RFC 6455 §4.1; an Extended CONNECT
    /// whose `:method` is `CONNECT` against a `GET` route, RFC 8441 §4 / RFC 9220 §3). Otherwise the
    /// method must match, with `HEAD` folded onto `GET` (RFC 9110 §9.3.2) as in ``respond(to:body:
    /// context:)``.
    ///
    /// The returned match names the table entry it came from, so ``respond(to:body:context:)`` can run
    /// it without scanning again.
    public func match(method: HTTPMethod, path: String, isUpgrade: Bool = false) -> RouteMatch? {
        let matchMethod: HTTPMethod = method == .head ? .get : method
        if !isUpgrade, !staticIndex.isEmpty,
            let entry = staticIndex[StaticKey(method: matchMethod, path: path)]
        {
            return RouteMatch(
                route: entry.metadata,
                parameters: RouteParameters(),
                handle: RouteMatch.Handle(
                    origin: identity, index: entry.index, method: method, path: path
                )
            )
        }
        let components = Self.pathComponents(of: path)
        for index in routes.indices {
            let route = routes[index]
            guard isUpgrade ? route.isWebSocket : route.method == matchMethod else {
                continue
            }
            guard let parameters = route.match(components) else {
                continue
            }
            return RouteMatch(
                route: Self.metadata(of: route),
                parameters: parameters,
                handle: RouteMatch.Handle(
                    origin: identity, index: index, method: method, path: path
                )
            )
        }
        return nil
    }

    /// The ``ResolvedRoute`` view of a matched route.
    private static func metadata(of route: Route) -> ResolvedRoute {
        ResolvedRoute(
            bodyLimit: route.bodyLimit,
            webSocketHandler: route.webSocketHandler,
            webSocketHub: route.webSocketHub,
            webSocketTopic: route.webSocketTopic,
            streamsBody: route.streamsBody,
            pattern: route.pattern
        )
    }

    /// The response when no route matched the method: an automatic `OPTIONS` (`204`), a `405` with
    /// `Allow` (RFC 9110 §15.5.6), or a `404` when the path is unknown.
    private static func unmatched(
        method: HTTPMethod,
        pathMethods: Set<HTTPMethod>
    ) -> ServerResponse {
        guard !pathMethods.isEmpty else {
            return ServerResponse(HTTPResponse(status: .notFound))
        }
        let methods = expand(pathMethods)
        return method == .options
            ? allow(status: .noContent, methods: methods)
            : allow(status: .methodNotAllowed, methods: methods)
    }

    /// A response carrying an `Allow` header listing `methods` (RFC 9110 §10.2.1).
    private static func allow(status: HTTPStatus, methods: [HTTPMethod]) -> ServerResponse {
        var head = HTTPResponse(status: status)
        _ = head.headerFields.setValue(
            methods.map(\.rawValue).joined(separator: ", "), for: .allow
        )
        return ServerResponse(head)
    }

    /// `pathMethods` plus the implicit `HEAD` (when `GET` is present) and `OPTIONS`, in a stable order.
    private static func expand(_ pathMethods: Set<HTTPMethod>) -> [HTTPMethod] {
        var methods = pathMethods
        if methods.contains(.get) { methods.insert(.head) }
        methods.insert(.options)
        return ordered(methods)
    }

    /// Every method any route serves, plus the implicit `HEAD`/`OPTIONS` — for `OPTIONS *`.
    private static func serverMethods(_ routes: [Route]) -> [HTTPMethod] {
        var methods: Set<HTTPMethod> = []
        for route in routes { methods.insert(route.method) }
        return expand(methods)
    }

    private static let methodOrder: [HTTPMethod] = [
        .get, .head, .post, .put, .patch, .delete, .options, .connect, .trace
    ]

    /// `methods` in a stable, conventional order; any custom method outside ``methodOrder`` sorts last.
    private static func ordered(_ methods: Set<HTTPMethod>) -> [HTTPMethod] {
        let known = methodOrder.filter(methods.contains)
        let extra = Array(methods)
            .filter { !methodOrder.contains($0) }
            .sorted { $0.rawValue < $1.rawValue }
        return known + extra
    }

    /// Splits a request-target path into segments, dropping the query/fragment and empty components so a
    /// trailing slash does not matter (RFC 3986 §3.3 / §3.4).
    static func pathComponents(of path: String) -> [Substring] {
        // Runs on every request head, so the ASCII case — every RFC 9112 request-target — scans UTF-8
        // bytes instead of segmenting `Character`s. Each cut is at an ASCII `/`, `?` or `#`, which is a
        // scalar boundary, and with no non-ASCII byte in the string every scalar is its own
        // `Character`: the result is exactly the `Character` split's. The first non-ASCII byte (an
        // HTTP/2 or HTTP/3 `:path` is not limited to ASCII) falls back to that split, combining marks
        // and all.
        let utf8 = path.utf8
        var components: [Substring] = []
        var start = utf8.startIndex
        var index = start
        while index < utf8.endIndex {
            let byte = utf8[index]
            if byte >= 0x80 {
                return path.prefix { $0 != "?" && $0 != "#" }.split(separator: "/")
            }
            if byte == UInt8(ascii: "?") || byte == UInt8(ascii: "#") {
                // A combining mark after it would fold it into a different `Character`, which the
                // `Character` scan would NOT stop at — only stop when the next byte is ASCII too.
                let next = utf8.index(after: index)
                if next < utf8.endIndex, utf8[next] >= 0x80 {
                    return path.prefix { $0 != "?" && $0 != "#" }.split(separator: "/")
                }
                break
            }
            if byte == UInt8(ascii: "/") {
                if start < index {
                    components.append(path[start ..< index])
                }
                start = utf8.index(after: index)
            }
            index = utf8.index(after: index)
        }
        if start < index {
            components.append(path[start ..< index])
        }
        return components
    }
}
