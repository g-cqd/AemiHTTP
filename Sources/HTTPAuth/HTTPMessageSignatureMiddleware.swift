//
//  HTTPMessageSignatureMiddleware.swift
//  HTTPAuth
//
//  RFC 9421 server-side request signature verification middleware. Fails closed with `401` on
//  missing/invalid signatures, enforces required covered components and timestamp freshness, and
//  stores the verified ``HTTPMessageSignature/Verified`` metadata on `RequestContext` (and sets
//  `.xAuthSubject` to the verified `keyid` when present).
//

internal import Foundation
public import HTTPCore
public import HTTPServer

/// Context storage key exposing the verified RFC 9421 signature metadata to downstream handlers.
public enum VerifiedMessageSignatureKey: RequestStorageKey {
    /// The verified RFC 9421 signature record.
    public typealias Value = HTTPMessageSignature.Verified
}

/// Middleware that verifies RFC 9421 HTTP Message Signatures on incoming requests.
public struct HTTPMessageSignatureMiddleware: HTTPMiddleware {
    /// Default epoch-seconds wall clock.
    public static let systemNow: @Sendable () -> Int64 = { Int64(Date().timeIntervalSince1970) }

    private let requiredComponents: [String]
    private let maxAgeSeconds: Int64?
    private let clockSkewSeconds: Int64
    private let now: @Sendable () -> Int64
    private let resolveKey:
        @Sendable (_ keyID: String?, _ alg: String?) -> HTTPMessageSignature.VerifyingKey?

    /// Creates an RFC 9421 request signature verification middleware.
    public init(
        requiredComponents: [String] = ["@method", "@path"],
        maxAgeSeconds: Int64? = 300,
        clockSkewSeconds: Int64 = 60,
        now: @escaping @Sendable () -> Int64 = Self.systemNow,
        resolveKey:
            @escaping @Sendable (_ keyID: String?, _ alg: String?) ->
            HTTPMessageSignature.VerifyingKey?
    ) {
        self.requiredComponents = requiredComponents
        self.maxAgeSeconds = maxAgeSeconds
        self.clockSkewSeconds = clockSkewSeconds
        self.now = now
        self.resolveKey = resolveKey
    }

    /// Verifies the request's RFC 9421 `Signature` + `Signature-Input` headers before invoking `next`.
    public func respond(
        to request: HTTPRequest,
        body: RequestBody,
        context: RequestContext,
        next: any HTTPResponder
    ) async -> ServerResponse {
        do {
            let verified = try HTTPMessageSignature.verify(
                request,
                requiredComponents: requiredComponents,
                maxAgeSeconds: maxAgeSeconds,
                clockSkewSeconds: clockSkewSeconds,
                now: now(),
                resolveKey: resolveKey
            )
            var enrichedRequest = request
            enrichedRequest.headerFields.removeAll(named: .xAuthSubject)
            if let keyID = verified.parameters.keyID {
                _ = enrichedRequest.headerFields.setValue(keyID, for: .xAuthSubject)
            }
            var enrichedContext = context
            enrichedContext[VerifiedMessageSignatureKey.self] = verified
            return await next.respond(to: enrichedRequest, body: body, context: enrichedContext)
        }
        catch {
            var fields = HTTPFields()
            _ = fields.setValue(#"Signature error="invalid_signature""#, for: .wwwAuthenticate)
            return ServerResponse(HTTPResponse(status: .unauthorized, headerFields: fields))
        }
    }
}
