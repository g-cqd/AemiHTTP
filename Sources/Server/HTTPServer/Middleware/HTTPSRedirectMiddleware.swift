//
//  HTTPSRedirectMiddleware.swift
//  HTTPServer
//
//  Redirects cleartext HTTP requests to HTTPS (`308 Permanent Redirect` by default so POST/PUT
//  methods are preserved). Requires an explicit `canonicalHost` (or allow-listed host) so an
//  attacker-crafted `Host` header can never turn the redirect into an open redirect (CWE-601).
//

public import HTTPCore

/// Redirects non-secure requests to HTTPS using a verified destination authority.
public struct HTTPSRedirectMiddleware: HTTPMiddleware {
    private let canonicalAuthority: String
    private let status: HTTPStatus

    /// Creates the middleware targeting `canonicalAuthority` (e.g. `"example.com"` or
    /// `"example.com:8443"`).
    public init(
        canonicalAuthority: String,
        status: HTTPStatus = .permanentRedirect
    ) {
        self.canonicalAuthority = canonicalAuthority
        self.status = status
    }

    /// Passes secure requests through; redirects cleartext requests to `https://<canonicalAuthority><path>`.
    public func respond(
        to request: HTTPRequest,
        body: RequestBody,
        context: RequestContext,
        next: any HTTPResponder
    ) async -> ServerResponse {
        if context.connection.isSecure || request.scheme == "https" {
            return await next.respond(to: request, body: body, context: context)
        }
        let path = request.path.hasPrefix("/") ? request.path : "/" + request.path
        var fields = HTTPFields()
        _ = fields.setValue("https://\(canonicalAuthority)\(path)", for: .location)
        return ServerResponse(HTTPResponse(status: status, headerFields: fields))
    }
}
