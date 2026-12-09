//
//  StaticOrProxyResponder.swift
//  HTTPProxy
//
//  Composes ``FileResponder`` (static-first with `.br`/`.zst`/`.gz` precompressed sidecars) and
//  ``ReverseProxyResponder`` into a single zero-hop edge responder with Caddy-class routing:
//  1. Explicit `pathRoutes` (`PrefixRoute`, checked first — e.g. `/mcp` -> MCP backend,
//     `/.well-known` / `/robots.txt` / `/llms.txt` -> dedicated agent-ready backend) bypass static
//     lookup completely.
//  2. `acceptRoutes` (`AcceptRoute`, e.g. `Accept: text/markdown` -> backend with `Vary: Accept`)
//     enable RFC 7231 / Cloudflare Markdown-for-Agents content negotiation even when a static HTML
//     file exists on disk.
//  3. `alwaysProxyPrefixes` (e.g. `/api`, `/healthz`, `/readyz`) go straight to the primary `proxy`.
//  4. All other `GET`/`HEAD` requests try `staticFiles` first; on `404`, matching
//     `fallbackProxyPrefixes` (or all misses when empty) fall back to `proxy`, else `notFoundPage`.
//

internal import Foundation
public import HTTPCore
public import HTTPServer

/// Static-first edge responder with per-prefix dedicated upstreams, `Accept`-header content-negotiated
/// proxy routes, direct-proxy prefixes, and proxy-on-miss fallback.
public struct StaticOrProxyResponder: WebSocketTunnelResponder {
    /// Routes a path prefix (or exact path, including `"/"` for root-only when `exact: true`) to a
    /// dedicated ``ReverseProxyResponder`` before static lookup.
    public struct PrefixRoute: Sendable {
        /// Path prefix (or exact path when `exact` is `true`) matched by this route.
        public let prefix: String
        /// When `true`, only matches `prefix` verbatim (e.g. `"/"` for root-only).
        public let exact: Bool
        /// Dedicated upstream proxy responder handling matched requests.
        public let proxy: ReverseProxyResponder

        /// Creates a dedicated path route.
        public init(prefix: String, exact: Bool = false, proxy: ReverseProxyResponder) {
            self.prefix = prefix
            self.exact = exact
            self.proxy = proxy
        }
    }

    /// Routes requests matching an `Accept` media type directly to a dedicated upstream proxy.
    ///
    /// Paths under `excludedPrefixes` (like `/assets`, `/api`, `/data`) bypass this route.
    public struct AcceptRoute: Sendable {
        /// Lowercased media type matched against the request `Accept` header (e.g. `"text/markdown"`).
        public let mediaType: String
        /// Path prefixes skipped by this `Accept` route (e.g. `/assets`, `/api`).
        public let excludedPrefixes: [String]
        /// Dedicated upstream proxy responder handling matched requests.
        public let proxy: ReverseProxyResponder

        /// Creates a content-negotiated `Accept` route.
        public init(
            mediaType: String,
            excludedPrefixes: [String] = [],
            proxy: ReverseProxyResponder
        ) {
            self.mediaType = mediaType.lowercased()
            self.excludedPrefixes = excludedPrefixes
            self.proxy = proxy
        }
    }

    private let staticFiles: FileResponder?
    private let proxy: ReverseProxyResponder
    private let pathRoutes: [PrefixRoute]
    private let acceptRoutes: [AcceptRoute]
    private let alwaysProxyPrefixes: [String]
    private let fallbackProxyPrefixes: [String]
    private let notFoundPage: FileResponder?
    private let proxyNonStaticMethods: Bool

    /// Creates a static-first + reverse-proxy responder (or a pure routed reverse proxy when
    /// `staticFiles` is `nil`).
    public init(
        staticFiles: FileResponder? = nil,
        proxy: ReverseProxyResponder,
        pathRoutes: [PrefixRoute] = [],
        acceptRoutes: [AcceptRoute] = [],
        alwaysProxyPrefixes: [String] = [],
        fallbackProxyPrefixes: [String] = [],
        notFoundPage: FileResponder? = nil,
        proxyNonStaticMethods: Bool = false
    ) {
        self.staticFiles = staticFiles
        self.proxy = proxy
        self.pathRoutes = pathRoutes
        self.acceptRoutes = acceptRoutes
        self.alwaysProxyPrefixes = alwaysProxyPrefixes
        self.fallbackProxyPrefixes = fallbackProxyPrefixes
        self.notFoundPage = notFoundPage
        self.proxyNonStaticMethods = proxyNonStaticMethods
    }

    /// Routes `request` across dedicated path routes, `Accept`-negotiated routes, direct-proxy prefixes,
    /// static files, and miss-fallback proxy.
    public func respond(
        to request: HTTPRequest,
        body: RequestBody,
        context: RequestContext
    ) async -> ServerResponse {
        let pathOnly = Self.pathOnly(request.path)
        if let matchedProxy = matchExplicitRoute(for: request, pathOnly: pathOnly) {
            return await matchedProxy.respond(to: request, body: body, context: context)
        }
        if Self.matchesAny(pathOnly, prefixes: alwaysProxyPrefixes) {
            return await proxy.respond(to: request, body: body, context: context)
        }
        guard let staticFiles else {
            return await proxy.respond(to: request, body: body, context: context)
        }
        guard request.method == .get || request.method == .head else {
            if proxyNonStaticMethods {
                return await proxy.respond(to: request, body: body, context: context)
            }
            return await staticFiles.respond(to: request, body: body, context: context)
        }
        var staticResponse = await staticFiles.respond(to: request, body: body, context: context)
        if staticResponse.head.status != .notFound {
            if !acceptRoutes.isEmpty {
                Self.appendVaryAccept(&staticResponse)
            }
            return staticResponse
        }
        if fallbackProxyPrefixes.isEmpty
            || Self.matchesAny(pathOnly, prefixes: fallbackProxyPrefixes)
        {
            return await proxy.respond(to: request, body: body, context: context)
        }
        if let notFoundPage {
            return await notFoundPage.respond(to: request, body: body, context: context)
        }
        return staticResponse
    }

    /// Always supports WebSocket tunneling through the matched route or fallback proxy.
    public var supportsWebSocketTunneling: Bool { true }

    /// Routes an incoming WebSocket upgrade through `pathRoutes`, `acceptRoutes`,
    /// `alwaysProxyPrefixes`, or the fallback `proxy`.
    public func openWebSocketTunnel(
        for request: HTTPRequest,
        context: RequestContext,
        isExtendedConnect: Bool
    ) async -> WebSocketTunnelOutcome {
        let pathOnly = Self.pathOnly(request.path)
        let target = matchExplicitRoute(for: request, pathOnly: pathOnly) ?? proxy
        return await target.openWebSocketTunnel(
            for: request,
            context: context,
            isExtendedConnect: isExtendedConnect
        )
    }

    private func matchExplicitRoute(
        for request: HTTPRequest,
        pathOnly: Substring
    ) -> ReverseProxyResponder? {
        for route in pathRoutes {
            let matched =
                route.exact
                ? (pathOnly == Substring(route.prefix))
                : Self.matches(pathOnly, prefix: route.prefix)
            if matched {
                return route.proxy
            }
        }
        if !acceptRoutes.isEmpty,
            let accept = request.headerFields[.accept]?.lowercased()
        {
            for route in acceptRoutes
            where Self.acceptsMediaType(accept, mediaType: route.mediaType)
                && !Self.matchesAny(pathOnly, prefixes: route.excludedPrefixes)
            {
                return route.proxy
            }
        }
        return nil
    }

    private static func appendVaryAccept(_ response: inout ServerResponse) {
        guard let ct = response.head.headerFields[.contentType]?.lowercased(),
            ct.hasPrefix("text/html")
        else {
            return
        }
        let existing = response.head.headerFields.values(for: .vary)
            .flatMap { $0.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) } }
        let alreadyHasAccept = existing.contains { $0.lowercased() == "accept" }
        guard !alreadyHasAccept else {
            return
        }
        let merged = (existing + ["Accept"]).joined(separator: ", ")
        _ = response.head.headerFields.setValue(merged, for: .vary)
    }

    private static func acceptsMediaType(_ acceptLower: String, mediaType: String) -> Bool {
        guard acceptLower.contains(mediaType) else {
            return false
        }
        for part in acceptLower.split(separator: ",") {
            let trimmed = part.trimmingCharacters(in: .whitespaces)
            guard trimmed.hasPrefix(mediaType) else {
                continue
            }
            if trimmed.contains(";q=0"), !trimmed.contains(";q=0.") {
                return false
            }
            if trimmed.contains("; q=0"), !trimmed.contains("; q=0.") {
                return false
            }
            return true
        }
        return false
    }

    private static func pathOnly(_ target: String) -> Substring {
        target.prefix { $0 != "?" && $0 != "#" }
    }

    private static func matchesAny(_ path: Substring, prefixes: [String]) -> Bool {
        for prefix in prefixes where matches(path, prefix: prefix) {
            return true
        }
        return false
    }

    private static func matches(_ path: Substring, prefix: String) -> Bool {
        guard !prefix.isEmpty else {
            return false
        }
        if prefix == "/" {
            return true
        }
        if prefix.hasSuffix("/") {
            return path.hasPrefix(prefix) || path == prefix.dropLast()
        }
        guard path.hasPrefix(prefix) else {
            return false
        }
        if path.count == prefix.count {
            return true
        }
        let next = path[path.index(path.startIndex, offsetBy: prefix.count)]
        return next == "/"
    }
}
