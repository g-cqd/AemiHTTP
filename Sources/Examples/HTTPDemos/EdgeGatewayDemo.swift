//
//  EdgeGatewayDemo.swift
//  HTTPDemos
//
//  Demo 3 — Edge gateway combining static asset serving, multi-upstream Power-of-Two-Choices
//  load balancing, circuit-breaker failover, active health probes, RFC 7239 `Forwarded` headers,
//  and declarative `ServiceStack` JSON export for `ah stack`.
//

public import HTTPProxy
public import HTTPServer
internal import HTTPTransport

/// Production edge gateway demo composing `StaticOrProxyResponder` + `ReverseProxyResponder`.
public struct EdgeGatewayDemo: Sendable {
    /// Upstream reverse proxy responder (exposed for health probes and pool inspection).
    public let proxy: ReverseProxyResponder
    /// Composed edge responder (static-first + `/api/*` proxied + security/compression/metrics).
    public let responder: any HTTPResponder

    /// Builds a static-first edge gateway forwarding `/api/*` to `upstreams` with P2C balancing.
    public init(
        staticRoot: String,
        upstreams: [ProxyUpstream],
        stripAPIPrefix: Bool = false,
        trustLoopback: Bool = true
    ) {
        let proxy = ReverseProxyResponder(
            upstreams: upstreams,
            balancing: .powerOfTwoChoices,
            hostPolicy: .rewriteToUpstream,
            stripPathPrefix: stripAPIPrefix ? "/api" : nil,
            trustedProxies: trustLoopback ? .loopback : .none
        )
        let files = FileResponder(root: staticRoot, precompressed: true, autoindex: false)
        let edge = StaticOrProxyResponder(
            staticFiles: files,
            proxy: proxy,
            alwaysProxyPrefixes: ["/api", "/healthz", "/readyz"],
            proxyNonStaticMethods: true
        )
        self.proxy = proxy
        self.responder =
            edge
            .layered(with: SecurityHeadersMiddleware())
            .layered(with: ServerHeaderMiddleware("ah-demo-edge/1.0"))
            .layered(with: CompressionMiddleware())
            .layered(with: RequestIDMiddleware(trustInbound: true))
    }

    /// Produces a declarative `ServiceStack` JSON model equivalent to this gateway for `ah stack`.
    public static func sampleServiceStack(
        listenPort: UInt16 = 8_080,
        staticDir: String = "./public",
        upstreams: [String] = ["http://127.0.0.1:9001", "http://127.0.0.1:9002"]
    ) -> ServiceStack {
        ServiceStack(
            sites: [
                ServiceStack.SiteSpec(
                    name: "edge-gateway",
                    host: "127.0.0.1",
                    port: listenPort,
                    maxThroughput: true,
                    compress: true,
                    cors: false,
                    securityHeaders: true,
                    accessLog: false,
                    rateLimitPerSecond: 500,
                    preserveHost: false,
                    trustLoopback: true,
                    balance: "p2c",
                    upstreams: upstreams,
                    staticDir: staticDir,
                    proxyPrefixes: ["/api"],
                    health: ServiceStack.HealthSpec(
                        path: "/healthz",
                        intervalSeconds: 5,
                        timeoutSeconds: 2
                    )
                )
            ]
        )
    }
}
