//
//  ServiceStackBuilder.swift
//  HTTPProxy
//
//  Translates a declarative ``ServiceStack/SiteSpec`` into a live ``HTTPResponder`` graph
//  (``MiddlewareChain`` wrapping ``StaticOrProxyResponder`` or ``ReverseProxyResponder``) plus the
//  active ``ReverseProxyResponder`` handles so ``ServiceStackRuntime`` can run active health probes
//  and hot-swap responders via ``HTTPServer/reloadResponder(_:)`` with zero dropped connections.
//

internal import Foundation
public import HTTPConcurrency
internal import HTTPCore
public import HTTPServer
internal import HTTPTransport

/// Builds runnable responder graphs from ``ServiceStack/SiteSpec`` definitions.
public enum ServiceStackBuilder: Sendable {
    /// Validation or URL-parsing failure when compiling a `ServiceStack` site.
    public enum BuildError: Error, CustomStringConvertible, Sendable {
        case invalidUpstream(String)
        case invalidHeader(String, String)
        case missingUpstreams(site: String)

        /// Human-readable description of the build error.
        public var description: String {
            switch self {
                case .invalidUpstream(let raw):
                    "invalid upstream URL '\(raw)'"
                case .invalidHeader(let name, let value):
                    "invalid HTTP header '\(name): \(value)'"
                case .missingUpstreams(let site):
                    "site '\(site)' requires at least one upstream or a staticDir"
            }
        }
    }

    /// A compiled site responder and the primary proxy handles that need active health probing.
    public struct BuiltSite: Sendable {
        /// Compiled root responder (middleware chain + static/proxy core).
        public let responder: any HTTPResponder
        /// Primary proxy responders whose upstream pools require active health probing.
        public let healthTargets: [ReverseProxyResponder]
    }

    /// Parses an upstream string (`http://host:port[/prefix]` or `https://host:port[/prefix]`).
    public static func parseUpstream(_ raw: String) throws -> ProxyUpstream {
        let scheme: String
        let rest: Substring
        if raw.hasPrefix("https://") {
            scheme = "https"
            rest = raw.dropFirst(8)
        }
        else if raw.hasPrefix("http://") {
            scheme = "http"
            rest = raw.dropFirst(7)
        }
        else {
            throw BuildError.invalidUpstream(raw)
        }
        let authorityEnd = rest.firstIndex(of: "/") ?? rest.endIndex
        let authority = rest[..<authorityEnd]
        let prefix = authorityEnd < rest.endIndex ? String(rest[authorityEnd...]) : ""
        let defaultPort: UInt16 = scheme == "https" ? 443 : 80
        if let colon = authority.lastIndex(of: ":"), !authority.hasSuffix("]") {
            guard let port = UInt16(authority[authority.index(after: colon)...]) else {
                throw BuildError.invalidUpstream(raw)
            }
            return ProxyUpstream(
                scheme: scheme,
                host: String(authority[..<colon]),
                port: port,
                pathPrefix: prefix
            )
        }
        return ProxyUpstream(
            scheme: scheme,
            host: String(authority),
            port: defaultPort,
            pathPrefix: prefix
        )
    }

    /// Builds a site's responder chain and health-probe targets from `spec`.
    public static func buildSite(
        _ spec: ServiceStack.SiteSpec,
        taskProvider: any TaskProvider = LiveTaskProvider()
    ) throws -> BuiltSite {
        let balancing: LoadBalancerPolicy =
            spec.balance.lowercased() == "p2c" ? .powerOfTwoChoices : .roundRobin
        let hostPolicy: ReverseProxyResponder.HostPolicy =
            spec.preserveHost ? .preserveIncoming : .rewriteToUpstream
        let trusted: IPPrefixSet = spec.trustLoopback ? .loopback : .none

        let primaryUpstreams = try spec.upstreams.map(parseUpstream)
        var healthTargets: [ReverseProxyResponder] = []
        let primaryProxy: ReverseProxyResponder?
        if !primaryUpstreams.isEmpty {
            let p = ReverseProxyResponder(
                upstreams: primaryUpstreams,
                balancing: balancing,
                hostPolicy: hostPolicy,
                stripPathPrefix: spec.stripPrefix,
                trustedProxies: trusted,
                resolveOverrides: spec.resolve,
                taskProvider: taskProvider
            )
            primaryProxy = p
            healthTargets.append(p)
        }
        else {
            primaryProxy = nil
        }

        let core = try buildCoreResponder(
            spec: spec,
            primaryProxy: primaryProxy,
            balancing: balancing,
            hostPolicy: hostPolicy,
            trusted: trusted,
            taskProvider: taskProvider
        )
        let middleware = try buildMiddleware(spec: spec)
        let responder: any HTTPResponder =
            middleware.isEmpty
            ? core
            : MiddlewareChain(middleware, terminatingAt: core)
        return BuiltSite(responder: responder, healthTargets: healthTargets)
    }

    private static func buildCoreResponder(
        spec: ServiceStack.SiteSpec,
        primaryProxy: ReverseProxyResponder?,
        balancing: LoadBalancerPolicy,
        hostPolicy: ReverseProxyResponder.HostPolicy,
        trusted: IPPrefixSet,
        taskProvider: any TaskProvider
    ) throws -> any HTTPResponder {
        if let staticDir = spec.staticDir {
            let fallbackProxy =
                primaryProxy
                ?? ReverseProxyResponder(
                    upstreams: [],
                    balancing: balancing,
                    hostPolicy: hostPolicy,
                    trustedProxies: trusted,
                    resolveOverrides: spec.resolve,
                    taskProvider: taskProvider
                )
            let pathRoutes = try spec.pathRoutes.map {
                route -> StaticOrProxyResponder.PrefixRoute in
                let targets = try route.upstreams.map(parseUpstream)
                return StaticOrProxyResponder.PrefixRoute(
                    prefix: route.prefix,
                    exact: route.exact,
                    proxy: ReverseProxyResponder(
                        upstreams: targets,
                        balancing: balancing,
                        hostPolicy: hostPolicy,
                        stripPathPrefix: route.stripPrefix,
                        trustedProxies: trusted,
                        resolveOverrides: spec.resolve,
                        taskProvider: taskProvider
                    )
                )
            }
            let acceptRoutes = try spec.acceptRoutes.map {
                route -> StaticOrProxyResponder.AcceptRoute in
                let targets = try route.upstreams.map(parseUpstream)
                return StaticOrProxyResponder.AcceptRoute(
                    mediaType: route.mediaType,
                    excludedPrefixes: route.excludePrefixes,
                    proxy: ReverseProxyResponder(
                        upstreams: targets,
                        balancing: balancing,
                        hostPolicy: hostPolicy,
                        trustedProxies: trusted,
                        resolveOverrides: spec.resolve,
                        taskProvider: taskProvider
                    )
                )
            }
            return StaticOrProxyResponder(
                staticFiles: FileResponder(
                    root: staticDir,
                    precompressed: true,
                    customMIMETypes: spec.mimeTypes
                ),
                proxy: fallbackProxy,
                pathRoutes: pathRoutes,
                acceptRoutes: acceptRoutes,
                alwaysProxyPrefixes: spec.proxyPrefixes,
                fallbackProxyPrefixes: spec.fallbackPrefixes,
                notFoundPage: spec.notFoundFile.map {
                    FileResponder(
                        root: staticDir,
                        precompressed: true,
                        notFoundFile: $0,
                        customMIMETypes: spec.mimeTypes
                    )
                }
            )
        }
        guard let primaryProxy else {
            throw BuildError.missingUpstreams(site: spec.name)
        }
        return primaryProxy
    }

    private static func buildMiddleware(spec: ServiceStack.SiteSpec) throws -> [any HTTPMiddleware]
    {
        var list: [any HTTPMiddleware] = [DateHeaderMiddleware(), ServerHeaderMiddleware("ah")]
        if spec.accessLog {
            list.append(AccessLogMiddleware { line in print(line) })
        }
        if spec.securityHeaders {
            list.append(SecurityHeadersMiddleware())
        }
        if spec.cors {
            list.append(CORSMiddleware())
        }
        if spec.maxInflight != nil || spec.adaptiveConcurrency {
            let maxInflight = max(1, spec.maxInflight ?? 1_024)
            let vegas =
                spec.adaptiveConcurrency
                ? VegasConcurrencyController(
                    initialLimit: min(64, maxInflight),
                    minLimit: min(8, maxInflight),
                    maxLimit: maxInflight
                )
                : nil
            list.append(
                LoadSheddingMiddleware(
                    maxInflight: maxInflight,
                    adaptiveConcurrency: vegas
                )
            )
        }
        if let rps = spec.rateLimitPerSecond, rps > 0 {
            list.append(
                RateLimitMiddleware(
                    limit: rps,
                    per: .seconds(1),
                    emitRateLimitHeaders: true
                )
            )
        }
        if !spec.headers.isEmpty {
            var extra: [HTTPField] = []
            for (name, value) in spec.headers.sorted(by: { $0.key < $1.key }) {
                guard let fieldName = HTTPFieldName(name),
                    let field = HTTPField(name: fieldName, value: value)
                else {
                    throw BuildError.invalidHeader(name, value)
                }
                extra.append(field)
            }
            list.append(
                SecurityHeadersMiddleware(
                    contentTypeOptions: false,
                    frameOptions: nil,
                    referrerPolicy: nil,
                    extraHeaders: extra
                )
            )
        }
        if spec.compress {
            list.append(CompressionMiddleware())
        }
        return list
    }
}
