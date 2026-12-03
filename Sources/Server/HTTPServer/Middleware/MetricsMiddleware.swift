//
//  MetricsMiddleware.swift
//  HTTPServer
//
//  Drives the ``HTTPMetrics`` observability seam: times the downstream responder chain and records one
//  metric per response (the RED signals). Implemented as ordinary middleware so it needs no hook inside
//  the server core — compose it like any other, and it costs nothing when not installed.
//
//  Generic over the clock so production uses the real ``ContinuousClock`` while tests inject a
//  deterministic one; the timing is monotonic (``ContinuousClock``), never wall-clock, so a system
//  clock step can't produce a negative or wildly inflated duration.
//

public import HTTPCore

/// Middleware that records a metric for every response via an injected ``HTTPMetrics`` sink.
public struct MetricsMiddleware<C: Clock>: HTTPMiddleware where C.Duration == Duration {
    private let metrics: any HTTPMetrics
    private let clock: C
    private let unmatchedLabel: String?

    /// Creates the middleware recording into `metrics`, timing the chain against `clock`.
    ///
    /// When `unmatchedLabel` is non-nil, requests without a matched route pattern (such as 404
    /// scans) record that fixed label instead of the raw request path, preventing high-cardinality
    /// label exhaustion (CWE-400). When `nil`, falls back to the query-stripped request path.
    public init(_ metrics: any HTTPMetrics, clock: C, unmatchedLabel: String? = nil) {
        self.metrics = metrics
        self.clock = clock
        self.unmatchedLabel = unmatchedLabel
    }

    /// Times the delegated response and records its method, route label, status, and duration.
    public func respond(
        to request: HTTPRequest,
        body: RequestBody,
        context: RequestContext,
        next: any HTTPResponder
    ) async -> ServerResponse {
        let start = clock.now
        let response = await next.respond(to: request, body: body, context: context)
        let label =
            context.routePattern
            ?? unmatchedLabel
            ?? Self.pathOnly(request.path)
        metrics.record(
            method: request.method,
            path: label,
            status: response.head.status,
            duration: start.duration(to: clock.now)
        )
        return response
    }

    /// Strips query and fragment so raw query parameters never enter metric labels.
    private static func pathOnly(_ target: String) -> String {
        guard
            let cut = target.utf8.firstIndex(where: {
                $0 == UInt8(ascii: "?") || $0 == UInt8(ascii: "#")
            })

        else {
            return target
        }
        return String(target[..<cut])
    }
}

extension MetricsMiddleware where C == ContinuousClock {
    /// Creates the middleware timing against the real ``ContinuousClock`` (the production default).
    public init(_ metrics: any HTTPMetrics, unmatchedLabel: String? = nil) {
        self.init(metrics, clock: ContinuousClock(), unmatchedLabel: unmatchedLabel)
    }
}
