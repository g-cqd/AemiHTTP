//
//  CSRFMiddleware.swift
//  HTTPServer
//
//  Cross-Site Request Forgery defense (CWE-352) modeled on W3C Fetch Metadata
//  (`Sec-Fetch-Site`) with an `Origin` / `Host` fallback for older browsers (the Go 1.25
//  `CrossOriginProtection` design). Zero state, zero tokens to synchronize across replicas:
//  safe methods (`GET`, `HEAD`, `OPTIONS`) always pass; unsafe browser requests with
//  `Sec-Fetch-Site: cross-site` or `same-site` (configurable) are rejected with `403 Forbidden`
//  unless their `Origin` is explicitly trusted.
//

public import HTTPCore

/// Blocks cross-site state-changing browser requests using `Sec-Fetch-Site` and `Origin`.
public struct CSRFMiddleware: HTTPMiddleware {
    private let trustedOrigins: Set<String>
    private let allowSameSite: Bool
    private let exemptPathPrefixes: [String]

    /// Creates CSRF protection.
    ///
    /// - Parameters:
    ///   - trustedOrigins: explicit cross-origin callers permitted to send unsafe requests
    ///     (e.g. `["https://partner.example"]`).
    ///   - allowSameSite: when `true`, `Sec-Fetch-Site: same-site` (subdomain) requests are
    ///     permitted alongside `same-origin` and `none`; defaults to `false` (strict same-origin).
    ///   - exemptPathPrefixes: path prefixes exempt from CSRF checks (e.g. webhook endpoints
    ///     authenticated by HMAC signatures rather than cookies).
    public init(
        trustedOrigins: Set<String> = [],
        allowSameSite: Bool = false,
        exemptPathPrefixes: [String] = []
    ) {
        self.trustedOrigins = trustedOrigins
        self.allowSameSite = allowSameSite
        self.exemptPathPrefixes = exemptPathPrefixes
    }

    /// Rejects cross-site unsafe requests with `403 Forbidden`, delegating everything else.
    public func respond(
        to request: HTTPRequest,
        body: RequestBody,
        context: RequestContext,
        next: any HTTPResponder
    ) async -> ServerResponse {
        if request.method == .get || request.method == .head || request.method == .options {
            return await next.respond(to: request, body: body, context: context)
        }
        if Self.isExempt(path: request.path, prefixes: exemptPathPrefixes) {
            return await next.respond(to: request, body: body, context: context)
        }
        if let origin = request.headerFields[.origin], trustedOrigins.contains(origin) {
            return await next.respond(to: request, body: body, context: context)
        }
        if let fetchSite = request.headerFields[.secFetchSite]?.lowercased() {
            let allowed =
                fetchSite == "same-origin" || fetchSite == "none"
                || (allowSameSite && fetchSite == "same-site")
            guard allowed else {
                return ServerResponse(HTTPResponse(status: .forbidden))
            }
            return await next.respond(to: request, body: body, context: context)
        }
        // Fallback when Sec-Fetch-Site is absent (older browsers): if an Origin header is present,
        // its host[:port] must match the request's effective authority (Host / :authority).
        if let origin = request.headerFields[.origin] {
            guard let authority = request.effectiveAuthority,
                Self.originMatchesAuthority(
                    origin: origin,
                    authority: authority,
                    requireHTTPS: context.connection.isSecure
                )
            else {
                return ServerResponse(HTTPResponse(status: .forbidden))
            }
        }
        return await next.respond(to: request, body: body, context: context)
    }

    /// Segment-aware prefix match that rejects `..` traversal segments and requires a `/` boundary
    /// (or exact match) so an exemption for `"/webhooks"` does not exempt `"/webhooks-admin"` or
    /// `"/webhooks/../account"` (CWE-352).
    private static func isExempt(path: String, prefixes: [String]) -> Bool {
        guard !prefixes.isEmpty else {
            return false
        }
        let pathOnly = String(path.prefix { $0 != "?" && $0 != "#" })
        guard !pathOnly.split(separator: "/").contains("..") else {
            return false
        }
        return prefixes.contains { prefix in
            guard pathOnly.hasPrefix(prefix) else {
                return false
            }
            if prefix.hasSuffix("/") || pathOnly.count == prefix.count {
                return true
            }
            let boundary = pathOnly.index(pathOnly.startIndex, offsetBy: prefix.count)
            return pathOnly[boundary] == "/"
        }
    }

    private static func originMatchesAuthority(
        origin: String,
        authority: String,
        requireHTTPS: Bool
    ) -> Bool {
        let utf8 = origin.utf8
        var cursor = utf8.startIndex
        let end = utf8.endIndex
        while cursor < end {
            if utf8[cursor] == UInt8(ascii: ":") {
                let s1 = utf8.index(after: cursor)
                if s1 < end, utf8[s1] == UInt8(ascii: "/") {
                    let s2 = utf8.index(after: s1)
                    if s2 < end, utf8[s2] == UInt8(ascii: "/") {
                        let scheme = origin[..<cursor].lowercased()
                        if requireHTTPS, scheme != "https" {
                            return false
                        }
                        let start = utf8.index(after: s2)
                        let originAuthority = origin[start...]
                        return originAuthority.lowercased() == authority.lowercased()
                    }
                }
            }
            cursor = utf8.index(after: cursor)
        }
        return false
    }
}
