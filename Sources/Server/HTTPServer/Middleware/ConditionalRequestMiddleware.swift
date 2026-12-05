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
public struct ConditionalRequestMiddleware: ResponseDecoratingMiddleware {
    /// Creates the middleware.
    public init() {
        // Stateless; nothing to configure.
    }

    /// Tags a cacheable response with an `ETag` and applies the RFC 9110 §13.2.2 preconditions.
    public func decorateResponse(
        _ response: inout ServerResponse,
        request: HTTPRequest,
        context _: RequestContext
    ) {
        guard isCacheable(request, response) else {
            return
        }
        let etag = resolveOrMintETag(on: &response)
        // Fast path: skip all precondition lookups when the request carries none of the four
        // conditional headers (each `contains` is a single UInt64 Bloom-mask bit test).
        let reqFields = request.headerFields
        let hasStateCond =
            reqFields.contains(.ifMatch) || reqFields.contains(.ifUnmodifiedSince)
        let hasCacheCond =
            reqFields.contains(.ifNoneMatch) || reqFields.contains(.ifModifiedSince)
        guard hasStateCond || hasCacheCond else {
            return
        }
        let lastModified = response.head.headerFields[.lastModified].flatMap(HTTPDate.parse)

        // (1) If-Match, else (2) If-Unmodified-Since — a failed state precondition is 412 (§13.2.2).
        if hasStateCond, failsStatePrecondition(request, etag: etag, lastModified: lastModified) {
            response = ServerResponse(HTTPResponse(status: .preconditionFailed))
            return
        }
        // (3) If-None-Match, else (4) If-Modified-Since — an unchanged representation is 304.
        if hasCacheCond, isNotModified(request, etag: etag, lastModified: lastModified) {
            response = notModified(etag: etag, from: response)
        }
    }

    private func resolveOrMintETag(on response: inout ServerResponse) -> String? {
        if let existing = response.head.headerFields[.etag] {
            return existing
        }
        guard response.stream == nil else {
            return nil
        }
        let minted = EntityTag.crc(for: response.body)
        if let field = HTTPField(name: .etag, value: minted) {
            response.head.headerFields.append(field)
        }
        return minted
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

    /// Evaluates an entity-tag header (`If-Match` / `If-None-Match`), falling back to its paired
    /// date header (`If-Unmodified-Since` / `If-Modified-Since`) per RFC 9110 §13.2.2.
    private func evaluatePrecondition(
        _ request: HTTPRequest,
        tagHeader: HTTPFieldName,
        dateHeader: HTTPFieldName,
        etag: String?,
        lastModified: Int?,
        whenMissingETag: Bool,
        tagTriggers: ([String], String) -> Bool,
        dateTriggers: (Int, Int) -> Bool
    ) -> Bool {
        let tags = request.headerFields.values(for: tagHeader)
        if !tags.isEmpty {
            guard let etag else {
                return whenMissingETag
            }
            return tagTriggers(tags, etag)
        }
        guard let headerDate = request.headerFields[dateHeader].flatMap(HTTPDate.parse),
            let lastModified
        else {
            return false
        }
        return dateTriggers(lastModified, headerDate)
    }

    /// Whether `If-Match` (strong) or, in its absence, `If-Unmodified-Since` fails (RFC 9110 §13.2.2).
    private func failsStatePrecondition(
        _ request: HTTPRequest,
        etag: String?,
        lastModified: Int?
    ) -> Bool {
        evaluatePrecondition(
            request,
            tagHeader: .ifMatch,
            dateHeader: .ifUnmodifiedSince,
            etag: etag,
            lastModified: lastModified,
            whenMissingETag: true,
            tagTriggers: { !EntityTag.strongMatches($0, $1) },
            dateTriggers: { $0 > $1 }
        )
    }

    /// Whether `If-None-Match` (weak) matches or, in its absence, `If-Modified-Since` is unmet (304).
    private func isNotModified(
        _ request: HTTPRequest,
        etag: String?,
        lastModified: Int?
    ) -> Bool {
        evaluatePrecondition(
            request,
            tagHeader: .ifNoneMatch,
            dateHeader: .ifModifiedSince,
            etag: etag,
            lastModified: lastModified,
            whenMissingETag: false,
            tagTriggers: EntityTag.weakMatches
        ) { $0 <= $1 }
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
