//
//  HardenedAPIDemo.swift
//  HTTPDemos
//
//  Demo 1 — Production hardened JSON REST API:
//  - RFC 6750 / RFC 7519 JWT Bearer authentication (`JWTMiddleware`) on `/v1/*` with strict
//    per-owner tenant isolation (spoofed `X-Auth-Subject` headers stripped at ingress).
//  - Public Kubernetes probes (`/healthz`, `/readyz`) and Prometheus exposition (`/metrics`).
//  - RFC 9457 `application/problem+json` error responses, `BodyLimitMiddleware` (64 KiB cap),
//    `RateLimitMiddleware` (bounded LRU, injected monotonic clock), `SecurityHeadersMiddleware`,
//    `RequestIDMiddleware`, `CompressionMiddleware`, and `MetricsMiddleware`.
//

public import HTTPAuth
public import HTTPConcurrency
internal import HTTPCore
public import HTTPObservability
public import HTTPServer

/// Production hardened JSON API demo with JWT auth, RFC 9457 errors, rate limiting, and metrics.
public struct HardenedAPIDemo: Sendable {
    /// Resource-exhaustion bounds (body cap, GCRA rate limit, store capacity).
    public struct Limits: Sendable {
        /// Maximum decoded request body size for JSON endpoints (bytes).
        public var maxBodyBytes: Int
        /// Per-client request budget per `rateLimitWindow`.
        public var rateLimit: Int
        /// GCRA rate-limit window duration.
        public var rateLimitWindow: Duration
        /// Maximum items retained in the bounded demo store.
        public var maxItems: Int

        /// Creates resource-exhaustion bounds for ``HardenedAPIDemo``.
        public init(
            maxBodyBytes: Int = 64 * 1_024,
            rateLimit: Int = 60,
            rateLimitWindow: Duration = .seconds(60),
            maxItems: Int = 1_000
        ) {
            self.maxBodyBytes = maxBodyBytes
            self.rateLimit = rateLimit
            self.rateLimitWindow = rateLimitWindow
            self.maxItems = maxItems
        }
    }

    /// Configuration seams injected so tests control keys, clocks, and limits deterministically.
    public struct Configuration: Sendable {
        /// Bound verification key (algorithm + secret/public key) for `/v1/*` Bearer tokens.
        public var jwtKey: JWT.Key
        /// Expected `aud` claim (optional).
        public var audience: String?
        /// Expected `iss` claim (optional).
        public var issuer: String?
        /// Resource-exhaustion limits.
        public var limits: Limits
        /// Wall-clock epoch seconds provider (injected for deterministic JWT/item timestamps).
        public var nowEpochSeconds: @Sendable () -> Double
        /// Monotonic nanoseconds provider (injected for deterministic rate-limit tests).
        public var monotonicNanos: MonotonicNowProvider
        /// Server header banner.
        public var serverBanner: String

        /// Creates a hardened API demo configuration.
        public init(
            jwtKey: JWT.Key,
            audience: String? = "ah-demo-api",
            issuer: String? = "ah-demo",
            limits: Limits = Limits(),
            nowEpochSeconds: @escaping @Sendable () -> Double = JWTMiddleware.systemNow,
            monotonicNanos: @escaping MonotonicNowProvider = LiveMonotonicClock.now,
            serverBanner: String = "ah-demo/1.0"
        ) {
            self.jwtKey = jwtKey
            self.audience = audience
            self.issuer = issuer
            self.limits = limits
            self.nowEpochSeconds = nowEpochSeconds
            self.monotonicNanos = monotonicNanos
            self.serverBanner = serverBanner
        }
    }

    /// Readiness probe flipped to draining during graceful shutdown.
    public let readiness: ReadinessProbe
    /// Prometheus exposition renderer for `/metrics`.
    public let exporter: PrometheusExporter
    /// Bounded owner-scoped item store backing `/v1/items`.
    public let store: BoundedItemStore
    /// Composed root responder ready to pass into `HTTPServer`.
    public let responder: any HTTPResponder

    /// Builds the complete hardened API responder stack.
    public init(
        configuration: Configuration,
        registry: PrometheusRegistry = PrometheusRegistry(),
        metrics: (any HTTPMetrics)? = nil
    ) {
        let readiness = ReadinessProbe()
        let exporter = PrometheusExporter(registry: registry)
        let store = BoundedItemStore(maxItems: configuration.limits.maxItems)
        let jwt = JWTMiddleware(
            key: configuration.jwtKey,
            audience: configuration.audience,
            issuer: configuration.issuer,
            now: configuration.nowEpochSeconds
        )
        let bodyLimit = BodyLimitMiddleware(maxBytes: configuration.limits.maxBodyBytes)
        let handlers = ItemHandlers(store: store, nowSeconds: configuration.nowEpochSeconds)

        let router = Router {
            Health.healthz()
            Health.readyz(probe: readiness)
            exporter.metricsRoute()
            RouteGroup("/v1", middleware: [jwt, bodyLimit]) {
                Route.get("/me", handler: handlers.whoami)
                Route.get("/items", handler: handlers.listItems)
                Route.post("/items", handler: handlers.createItem)
                Route.get("/items/:id", handler: handlers.getItem)
                Route.delete("/items/:id", handler: handlers.deleteItem)
            }
        }

        let rateLimiter = RateLimitMiddleware(
            limit: configuration.limits.rateLimit,
            per: configuration.limits.rateLimitWindow,
            emitRateLimitHeaders: true,
            now: configuration.monotonicNanos
        )
        let sink: any HTTPMetrics = metrics ?? MetricsSink()
        let nowSeconds = configuration.nowEpochSeconds

        self.readiness = readiness
        self.exporter = exporter
        self.store = store
        self.responder =
            router
            .layered(with: SecurityHeadersMiddleware())
            .layered(with: ServerHeaderMiddleware(configuration.serverBanner))
            .layered(with: DateHeaderMiddleware { Int(nowSeconds()) })
            .layered(with: CompressionMiddleware())
            .layered(with: rateLimiter)
            .layered(with: RequestIDMiddleware(trustInbound: true))
            .layered(with: MetricsMiddleware(sink))
    }

    private struct ItemHandlers: Sendable {
        let store: BoundedItemStore
        let nowSeconds: @Sendable () -> Double
        let itemEncoder = AemiJSONBodyEncoder<DemoItem>()
        let listEncoder = AemiJSONBodyEncoder<[DemoItem]>()
        let createDecoder = AemiJSONBodyDecoder<CreateDemoItemRequest>()

        @Sendable
        func whoami(
            _ request: HTTPRequest, _: RequestBody, _: RequestContext
        ) async -> ServerResponse {
            withSubject(request) { subject in
                .json(Array("{\"subject\":\"\(Self.jsonEscaped(subject))\"}".utf8))
            }
        }

        @Sendable
        func listItems(
            _ request: HTTPRequest, _: RequestBody, _: RequestContext
        ) async -> ServerResponse {
            withSubject(request) { owner in
                (try? .encoded(store.list(owner: owner), using: listEncoder))
                    ?? .problem(status: .internalServerError, detail: "Encoding failed")
            }
        }

        @Sendable
        func createItem(
            _ request: HTTPRequest, _ body: RequestBody, _: RequestContext
        ) async -> ServerResponse {
            guard let owner = request.headerFields[.xAuthSubject] else {
                return .problem(status: .unauthorized, detail: "Missing verified subject")
            }
            guard let payload = try? await body.decode(using: createDecoder, for: request) else {
                return .problem(
                    status: .badRequest,
                    detail: "Body must be valid JSON matching {\"title\": string}",
                    title: "Invalid JSON payload",
                    type: "urn:ah-demo:invalid-payload"
                )
            }
            return persist(payload.title, owner: owner)
        }

        @Sendable
        func getItem(
            _ request: HTTPRequest, _: RequestBody, _ context: RequestContext
        ) async -> ServerResponse {
            withOwnedID(request, context) { owner, id in
                guard let item = store.item(id: id, owner: owner) else {
                    return .problem(status: .notFound, detail: "Item not found")
                }
                return (try? .encoded(item, using: itemEncoder))
                    ?? .problem(status: .internalServerError, detail: "Encoding failed")
            }
        }

        @Sendable
        func deleteItem(
            _ request: HTTPRequest, _: RequestBody, _ context: RequestContext
        ) async -> ServerResponse {
            withOwnedID(request, context) { owner, id in
                do {
                    try store.delete(id: id, owner: owner)
                    return .status(.noContent)
                }
                catch {
                    return .problem(status: .notFound, detail: "Item not found")
                }
            }
        }

        private func withSubject(
            _ request: HTTPRequest, _ body: (String) -> ServerResponse
        ) -> ServerResponse {
            guard let subject = request.headerFields[.xAuthSubject] else {
                return .problem(status: .unauthorized, detail: "Missing verified subject")
            }
            return body(subject)
        }

        private func withOwnedID(
            _ request: HTTPRequest,
            _ context: RequestContext,
            _ body: (String, String) -> ServerResponse
        ) -> ServerResponse {
            withSubject(request) { owner in
                guard let id = context.parameters["id"] else {
                    return .problem(status: .notFound, detail: "Item not found")
                }
                return body(owner, id)
            }
        }

        private func persist(_ title: String, owner: String) -> ServerResponse {
            do {
                let created = try store.create(
                    rawTitle: title, owner: owner, nowSeconds: Int(nowSeconds())
                )
                return (try? .encoded(created, using: itemEncoder, status: .created))
                    ?? .problem(status: .internalServerError, detail: "Encoding failed")
            }
            catch DemoStoreError.invalidTitle {
                return .problem(
                    status: HTTPStatus(code: 422) ?? .badRequest,
                    detail: "Title must be 1...120 printable UTF-8 bytes",
                    title: "Invalid title",
                    type: "urn:ah-demo:invalid-title"
                )
            }
            catch DemoStoreError.capacityReached(let limit) {
                return .problem(
                    status: HTTPStatus(code: 507) ?? .serviceUnavailable,
                    detail: "Store reached bounded limit of \(limit) items",
                    title: "Store full",
                    type: "urn:ah-demo:capacity-reached"
                )
            }
            catch {
                return .problem(status: .notFound)
            }
        }

        private static func jsonEscaped(_ value: String) -> String {
            var out = ""
            out.reserveCapacity(value.count)
            for scalar in value.unicodeScalars {
                switch scalar {
                    case "\"":
                        out.append(#"\""#)
                    case "\\":
                        out.append(#"\\"#)
                    case "\n":
                        out.append("\n")
                    case "\r":
                        out.append("\r")
                    case "\t":
                        out.append("\t")
                    default:
                        if scalar.value >= 0x20 {
                            out.unicodeScalars.append(scalar)
                        }
                }
            }
            return out
        }
    }
}
