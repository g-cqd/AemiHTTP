//
//  DateHeaderMiddleware.swift
//  HTTPServer
//
//  Stamps the `Date` response header (RFC 9110 §6.6.1) in IMF-fixdate form. The clock is injected as a
//  Unix-timestamp provider, so the default uses wall-clock time while tests pin it deterministically.
//

public import HTTPCore

#if canImport(Darwin)
    internal import Darwin
#elseif canImport(Glibc)
    internal import Glibc
#endif

/// Adds a `Date` header (RFC 9110 §6.6.1) to responses that lack one.
public struct DateHeaderMiddleware: HTTPMiddleware {
    private let now: @Sendable () -> Int
    /// Formats the `Date` string once per whole-second tick in a lock-free per-thread cache, so the
    /// hot path reuses one string per second with zero locking.
    private let cache = DateCache()

    /// Creates the middleware reading the system wall clock via POSIX `time(nil)`.
    public init() {
        self.now = { Int(time(nil)) }
    }

    /// Creates the middleware with an injected clock — `now` returns seconds since the Unix epoch.
    public init(now: @escaping @Sendable () -> Int) {
        self.now = now
    }

    /// Delegates, then stamps `Date` if the responder did not set it.
    public func respond(
        to request: HTTPRequest,
        body: RequestBody,
        context: RequestContext,
        next: any HTTPResponder
    ) async -> ServerResponse {
        var response = await next.respond(to: request, body: body, context: context)
        if !response.head.headerFields.contains(.date),
            let dateField = cache.field(for: now())
        {
            response.head.headerFields.append(dateField)
        }
        return response
    }
}
