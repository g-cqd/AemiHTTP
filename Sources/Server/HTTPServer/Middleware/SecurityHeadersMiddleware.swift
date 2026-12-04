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
    private let staticFields: [HTTPField]
    private let hstsField: HTTPField?
    private let enforceHTTPSForHSTS: Bool

    /// Creates the middleware. `strictTransportSecurity` is off by default; when configured and
    /// `enforceHTTPSForHSTS` is `true` (the default), it is stamped only on secure requests
    /// (`context.connection.isSecure` or `request.scheme == "https"`) as RFC 6797 §7.2 requires.
    /// `extraHeaders` carries additional pre-validated static headers (e.g. `Link`, `Content-Signal`)
    /// stamped without per-request allocation when absent from the responder's response.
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
        enforceHTTPSForHSTS: Bool = true,
        extraHeaders: [HTTPField] = []
    ) {
        var list: [HTTPField] = []
        let candidates: [(HTTPFieldName, String?)] = [
            (.xContentTypeOptions, contentTypeOptions ? "nosniff" : nil),
            (.xFrameOptions, frameOptions),
            (.referrerPolicy, referrerPolicy),
            (.contentSecurityPolicy, contentSecurityPolicy),
            (.crossOriginOpenerPolicy, crossOriginOpenerPolicy),
            (.crossOriginEmbedderPolicy, crossOriginEmbedderPolicy),
            (.crossOriginResourcePolicy, crossOriginResourcePolicy),
            (.permissionsPolicy, permissionsPolicy)
        ]
        for (name, value) in candidates {
            if let value, let field = HTTPField(name: name, value: value) {
                list.append(field)
            }
        }
        list.append(contentsOf: extraHeaders)
        self.staticFields = list
        self.hstsField = strictTransportSecurity.flatMap {
            HTTPField(name: .strictTransportSecurity, value: $0)
        }
        self.enforceHTTPSForHSTS = enforceHTTPSForHSTS
    }

    /// Delegates, then stamps each pre-validated configured header that the responder did not set.
    public func respond(
        to request: HTTPRequest,
        body: RequestBody,
        context: RequestContext,
        next: any HTTPResponder
    ) async -> ServerResponse {
        var response = await next.respond(to: request, body: body, context: context)
        for field in staticFields where !response.head.headerFields.contains(field.name) {
            response.head.headerFields.append(field)
        }
        if let hstsField,
            !response.head.headerFields.contains(.strictTransportSecurity),
            !enforceHTTPSForHSTS || context.connection.isSecure || request.scheme == "https"
        {
            response.head.headerFields.append(hstsField)
        }
        return response
    }
}
