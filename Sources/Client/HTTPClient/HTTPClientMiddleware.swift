//
//  HTTPClientMiddleware.swift
//  HTTPClient
//
//  The outbound middleware seam for ``HTTPClient`` — symmetric to `HTTPServer`'s
//  `HTTPMiddleware`. Compose tracing propagation, bearer-token injection, custom retries, circuit
//  breakers, or request logging around outbound calls without modifying client internals.
//

public import HTTPCore

/// Intercepts outbound ``HTTPClient`` buffered exchanges.
public protocol HTTPClientMiddleware: Sendable {
    /// Inspects or transforms `request` and `body`, delegates to `next`, and inspects or
    /// transforms the returned ``HTTPClientResponse``.
    func intercept(
        _ request: HTTPRequest,
        body: [UInt8],
        next: @Sendable (HTTPRequest, [UInt8]) async throws(HTTPClientError) -> HTTPClientResponse
    ) async throws(HTTPClientError) -> HTTPClientResponse
}
