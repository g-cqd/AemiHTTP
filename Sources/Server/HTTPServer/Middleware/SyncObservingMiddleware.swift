//
//  SyncObservingMiddleware.swift
//  HTTPServer
//
//  Optional fast-path protocol for synchronous pre/post observing middlewares (such as metrics).
//

public import HTTPCore

/// Optional fast path for synchronous observing/timing middlewares (such as ``MetricsMiddleware``)
/// that record an opaque `UInt64` token before `next` and consume it after `next` without boxing.
public protocol SyncObservingMiddleware: HTTPMiddleware {
    /// Captures a lightweight token (e.g. monotonic clock nanoseconds) before invoking `next`.
    func beginObservation(request: HTTPRequest, context: RequestContext) -> UInt64

    /// Completes observation after `next` (or a short-circuit) returns `response`.
    func endObservation(
        token: UInt64,
        request: HTTPRequest,
        context: RequestContext,
        response: ServerResponse
    )
}
