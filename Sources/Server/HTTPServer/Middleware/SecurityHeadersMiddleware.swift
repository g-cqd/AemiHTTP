//
//  SecurityHeadersMiddleware.swift
//  HTTPServer
//
//  Adds the common hardening response headers (each only if the responder did not set it): MIME-sniff
//  protection, clickjacking/framing policy, referrer policy, and optionally HSTS (RFC 6797) and a
//  Content-Security-Policy. All are configurable, since the right values are deployment-specific.
//

public import HTTPCore

/// Stamps security response headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`,
/// and optionally `Strict-Transport-Security` / `Content-Security-Policy`).
///
/// This middleware is independent of client authentication — it runs regardless of how, or whether, the
/// client authenticated. For pairing mutual TLS (`TransportTLS.clientAuth`, which surfaces the verified
/// client-cert subject as `X-Client-Cert-Subject`) with the `HTTPAuth` middlewares, see *Mutual TLS +
/// application authentication* in `docs/Security.md`.
public struct SecurityHeadersMiddleware: HTTPMiddleware {
    private let staticHeaders: [(HTTPFieldName, String)]
    private let strictTransportSecurity: String?
    private let enforceHTTPSForHSTS: Bool

    /// Creates the middleware. `strictTransportSecurity` is off by default; when configured and
    /// `enforceHTTPSForHSTS` is `true` (the default), it is stamped only on secure requests
    /// (`context.connection.isSecure` or `request.scheme == "https"`) as RFC 6797 §7.2 requires.
    public init(
        contentTypeOptions: Bool = true,
        frameOptions: String? = "DENY",
        referrerPolicy: String? = "no-referrer",
        strictTransportSecurity: String? = nil,
        contentSecurityPolicy: String? = nil,
        crossOriginOpenerPolicy: String? = nil,
        crossOriginEmbedderPolicy: String? = nil,
        crossOriginResourcePolicy: String? = nil,
        permissionsPolicy: String? = nil,
        enforceHTTPSForHSTS: Bool = true
    ) {
        var list: [(HTTPFieldName, String)] = []
        if contentTypeOptions { list.append((.xContentTypeOptions, "nosniff")) }
        if let frameOptions { list.append((.xFrameOptions, frameOptions)) }
        if let referrerPolicy { list.append((.referrerPolicy, referrerPolicy)) }
        if let contentSecurityPolicy {
            list.append((.contentSecurityPolicy, contentSecurityPolicy))
        }
        if let crossOriginOpenerPolicy {
            list.append((.crossOriginOpenerPolicy, crossOriginOpenerPolicy))
        }
        if let crossOriginEmbedderPolicy {
            list.append((.crossOriginEmbedderPolicy, crossOriginEmbedderPolicy))
        }
        if let crossOriginResourcePolicy {
            list.append((.crossOriginResourcePolicy, crossOriginResourcePolicy))
        }
        if let permissionsPolicy { list.append((.permissionsPolicy, permissionsPolicy)) }
        self.staticHeaders = list
        self.strictTransportSecurity = strictTransportSecurity
        self.enforceHTTPSForHSTS = enforceHTTPSForHSTS
    }

    /// Delegates, then stamps each configured header that the responder did not already set.
    public func respond(
        to request: HTTPRequest,
        body: RequestBody,
        context: RequestContext,
        next: any HTTPResponder
    ) async -> ServerResponse {
        var response = await next.respond(to: request, body: body, context: context)
        for (name, value) in staticHeaders {
            setIfAbsent(value, name, &response)
        }
        if let strictTransportSecurity,
            !enforceHTTPSForHSTS || context.connection.isSecure || request.scheme == "https"
        {
            setIfAbsent(strictTransportSecurity, .strictTransportSecurity, &response)
        }
        return response
    }

    private func setIfAbsent(
        _ value: String?, _ name: HTTPFieldName, _ response: inout ServerResponse
    ) {
        guard let value, !response.head.headerFields.contains(name) else {
            return
        }
        _ = response.head.headerFields.append(value, for: name)
    }
}
