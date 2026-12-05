//
//  ConditionalAsyncMiddleware.swift
//  HTTPServer
//
//  Optional fast-path protocol for middlewares that only suspend when a cheap request check matches.
//

public import HTTPCore

/// Optional fast path for ``HTTPMiddleware``s that only need to run asynchronously when a cheap
/// synchronous predicate on `request` matches.
///
/// When `requiresAsyncHandling(for:)` returns `false`, the stage is skipped with zero async frame
/// overhead (for example, ``DecompressionMiddleware`` on requests without `Content-Encoding`).
public protocol ConditionalAsyncMiddleware: HTTPMiddleware {
    /// Returns `true` if this request requires the full async `respond(to:body:context:next:)`.
    func requiresAsyncHandling(for request: HTTPRequest) -> Bool
}
