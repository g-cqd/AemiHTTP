//
//  ConditionalRequestMiddleware.swift
//  HTTPServer
//
//  Conditional requests (RFC 9110 §13). For a successful GET/HEAD the middleware derives validators —
//  an `ETag` from the body (unless the responder set one) and any responder-supplied `Last-Modified` —
//  then evaluates the request's preconditions in the order §13.2.2 mandates: `If-Match` /
//  `If-Unmodified-Since` gate with `412 Precondition Failed`, and `If-None-Match` / `If-Modified-Since`
//  collapse an unchanged representation to `304 Not Modified` with no body. The ETag is
//  `"<size>-<crc32>"` — strong enough for a cache validator, no crypto.
//
//  Scope: GET/HEAD. A precondition on an unsafe method (PUT/DELETE) must be enforced by the handler
//  *before* it mutates state; a response-decorating middleware runs too late to prevent the mutation.
//

public import HTTPCore

/// Adds validators and evaluates the conditional-request preconditions (RFC 9110 §13).
public struct ConditionalRequestMiddleware: HTTPMiddleware {
    /// Creates the middleware.
    public init() {
        // Stateless; nothing to configure.
    }

    /// Delegates, tags a cacheable response with an `ETag`, then applies the §13.2.2 precondition order.
    public func respond(
        to request: HTTPRequest,
        body: RequestBody,
        context: RequestContext,
        next: any HTTPResponder
    ) async -> ServerResponse {
        var response = await next.respond(to: request, body: body, context: context)
        guard isCacheable(request, response) else {
            return response
        }
        let etag: String?
        if let existing = response.head.headerFields[.etag] {
            etag = existing
        }
        else if response.stream == nil {
            let minted = EntityTag.crc(for: response.body)
            _ = response.head.headerFields.setValue(minted, for: .etag)
            etag = minted
        }
        else {
            etag = nil
        }
        let lastModified = response.head.headerFields[.lastModified].flatMap(HTTPDate.parse)

        // (1) If-Match, else (2) If-Unmodified-Since — a failed state precondition is 412 (§13.2.2).
        if failsStatePrecondition(request, etag: etag, lastModified: lastModified) {
            return ServerResponse(HTTPResponse(status: .preconditionFailed))
        }
        // (3) If-None-Match, else (4) If-Modified-Since — an unchanged representation is 304.
        if isNotModified(request, etag: etag, lastModified: lastModified) {
            return notModified(etag: etag, from: response)
        }
        return response
    }

    /// Only a successful GET/HEAD response is validated (RFC 9110 §13 / §9.3.1–2).
    ///
    /// A streamed response cannot be hashed without buffering, so it participates only when the
    /// responder supplied an explicit `ETag` or `Last-Modified`.
    private func isCacheable(_ request: HTTPRequest, _ response: ServerResponse) -> Bool {
        guard request.method == .get || request.method == .head, response.head.status == .ok
        else {
            return false
        }
        if response.stream != nil {
            return response.head.headerFields.contains(.etag)
                || response.head.headerFields.contains(.lastModified)
        }
        return !response.body.isEmpty
    }

    /// Whether `If-Match` (strong) or, in its absence, `If-Unmodified-Since` fails (RFC 9110 §13.2.2).
    private func failsStatePrecondition(
        _ request: HTTPRequest,
        etag: String?,
        lastModified: Int?
    ) -> Bool {
        let ifMatch = request.headerFields.values(for: .ifMatch)
        if !ifMatch.isEmpty {
            guard let etag else {
                return true
            }
            return !EntityTag.strongMatches(ifMatch, etag)
        }
        let ifUnmodifiedSince = request.headerFields[.ifUnmodifiedSince].flatMap(HTTPDate.parse)
        guard let ifUnmodifiedSince, let lastModified else {
            return false
        }
        // Modified after the date → the precondition is false (412).
        return lastModified > ifUnmodifiedSince
    }

    /// Whether `If-None-Match` (weak) matches or, in its absence, `If-Modified-Since` is unmet — the
    /// representation is unchanged, so the response collapses to 304 (RFC 9110 §13.2.2).
    private func isNotModified(
        _ request: HTTPRequest,
        etag: String?,
        lastModified: Int?
    ) -> Bool {
        let ifNoneMatch = request.headerFields.values(for: .ifNoneMatch)
        if !ifNoneMatch.isEmpty {
            guard let etag else {
                return false
            }
            return EntityTag.weakMatches(ifNoneMatch, etag)
        }
        let ifModifiedSince = request.headerFields[.ifModifiedSince].flatMap(HTTPDate.parse)
        guard let ifModifiedSince, let lastModified else {
            return false
        }
        // Not modified since the date → 304.
        return lastModified <= ifModifiedSince
    }

    /// A `304` carrying the validators, cache directives, and selection metadata required by
    /// RFC 9110 §15.4.5 (`Vary`, `Expires`, `Date`, `Content-Location` alongside `ETag`,
    /// `Cache-Control`, and `Last-Modified`).
    private func notModified(etag: String?, from response: ServerResponse) -> ServerResponse {
        var head = HTTPResponse(status: .notModified)
        if let etag {
            _ = head.headerFields.setValue(etag, for: .etag)
        }
        let preserved: [HTTPFieldName] = [
            .cacheControl, .lastModified, .vary, .expires, .date, .contentLocation
        ]
        for name in preserved {
            for value in response.head.headerFields.values(for: name) {
                _ = head.headerFields.append(value, for: name)
            }
        }
        return ServerResponse(head)
    }
}
