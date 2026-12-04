//
//  StaticOrProxyResponder.swift
//  HTTPProxy
//
//  Composes ``FileResponder`` (static-first with `.br`/`.zst`/`.gz` precompressed sidecars) and
//  ``ReverseProxyResponder`` into a single zero-hop edge responder matching Caddy's static-first +
//  path-routed proxy pattern:
//  1. Paths matching `alwaysProxyPrefixes` (e.g. `/api/`, `/healthz`, `/readyz`) go straight to `proxy`.
//  2. All other requests try `staticFiles` first (only `GET`/`HEAD`).
//  3. If `staticFiles` returns `404` and the path matches `fallbackProxyPrefixes` (or `fallbackProxyPrefixes`
//     is empty, meaning any static miss falls back), the request is forwarded to `proxy`.
//  4. Non-GET/HEAD requests outside `alwaysProxyPrefixes` are forwarded when `proxyNonStaticMethods` is `true`,
//     else delegated to `staticFiles` (`405`).
//

public import HTTPCore
public import HTTPServer

/// Static-first edge responder with path-prefix direct proxying and proxy-on-miss fallback.
public struct StaticOrProxyResponder: HTTPResponder {
    private let staticFiles: FileResponder
    private let proxy: ReverseProxyResponder
    private let alwaysProxyPrefixes: [String]
    private let fallbackProxyPrefixes: [String]
    private let notFoundPage: FileResponder?
    private let proxyNonStaticMethods: Bool

    /// Creates a static-first + reverse-proxy responder.
    ///
    /// - Parameters:
    ///   - staticFiles: primary static file responder (should have `notFoundFile: nil` so misses return
    ///     empty `404` and can trigger fallback; supply `notFoundFile` via `notFoundPage` below).
    ///   - proxy: upstream reverse proxy responder.
    ///   - alwaysProxyPrefixes: path prefixes or exact paths forwarded directly to `proxy` without
    ///     checking disk (e.g. `["/api", "/healthz", "/readyz", "/data/search/search-manifest.json"]`).
    ///   - fallbackProxyPrefixes: path prefixes where a static `404` falls back to `proxy` (e.g.
    ///     `["/docs", "/data/frameworks"]`). Empty means *every* static `404` falls back to `proxy`.
    ///   - notFoundPage: optional ``FileResponder`` configured with `notFoundFile` to render a custom
    ///     `404` page when neither static nor fallback proxy handled the miss.
    ///   - proxyNonStaticMethods: forward non-GET/HEAD methods directly to `proxy` (default `false`).
    public init(
        staticFiles: FileResponder,
        proxy: ReverseProxyResponder,
        alwaysProxyPrefixes: [String] = [],
        fallbackProxyPrefixes: [String] = [],
        notFoundPage: FileResponder? = nil,
        proxyNonStaticMethods: Bool = false
    ) {
        self.staticFiles = staticFiles
        self.proxy = proxy
        self.alwaysProxyPrefixes = alwaysProxyPrefixes
        self.fallbackProxyPrefixes = fallbackProxyPrefixes
        self.notFoundPage = notFoundPage
        self.proxyNonStaticMethods = proxyNonStaticMethods
    }

    /// Routes `request` across direct-proxy prefixes, static files, and miss-fallback proxy.
    public func respond(
        to request: HTTPRequest,
        body: RequestBody,
        context: RequestContext
    ) async -> ServerResponse {
        let pathOnly = Self.pathOnly(request.path)
        if Self.matchesAny(pathOnly, prefixes: alwaysProxyPrefixes) {
            return await proxy.respond(to: request, body: body, context: context)
        }
        guard request.method == .get || request.method == .head else {
            if proxyNonStaticMethods {
                return await proxy.respond(to: request, body: body, context: context)
            }
            return await staticFiles.respond(to: request, body: body, context: context)
        }
        let staticResponse = await staticFiles.respond(to: request, body: body, context: context)
        if staticResponse.head.status != .notFound {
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
