//
//  CORSMiddleware.swift
//  HTTPServer
//
//  Cross-Origin Resource Sharing (WHATWG Fetch). A request-inspecting, optionally short-circuiting
//  middleware: a CORS preflight (an `OPTIONS` carrying `Access-Control-Request-Method`) is answered
//  directly with `204` and the allow-headers; every other response is decorated with
//  `Access-Control-Allow-Origin`. Configuration is a value type, so a consumer tunes or replaces it.
//

public import HTTPCore

/// Applies CORS headers and answers CORS preflights (WHATWG Fetch / RFC 6454).
public struct CORSMiddleware: HTTPMiddleware {
    /// Which origins are permitted to read responses cross-origin.
    public enum AllowedOrigin: Sendable {
        /// Any origin (`Access-Control-Allow-Origin: *`). A wildcard is always credential-free: pairing
        /// `*` (or a reflected arbitrary origin) with credentials is a total cross-origin bypass
        /// (CWE-942), so ``CORSMiddleware`` suppresses credentials for this case (Fetch §3.2.5).
        case any

        /// A single fixed origin (credentials permitted).
        case exact(String)

        /// An allow-list: the request `Origin` is reflected (with `Vary: Origin`) only when it exactly
        /// matches one of these, and otherwise denied — the safe way to do credentialed multi-origin
        /// CORS.
        case allowList([String])

        /// A dynamic predicate (e.g. subdomain matching); a permitted `Origin` is reflected with
        /// `Vary: Origin`, and credentials follow `allowCredentials`.
        case predicate(@Sendable (String) -> Bool)
    }

    private let allowedOrigin: AllowedOrigin
    private let allowListSet: Set<String>
    private let allowedMethodsHeader: String
    private let allowedHeadersHeader: String
    private let exposedHeadersHeader: String?
    private let maxAgeHeader: String?
    private let allowCredentials: Bool

    /// Creates the middleware with the origins, methods, and headers to permit cross-origin.
    public init(
        allowedOrigin: AllowedOrigin = .any,
        allowedMethods: [HTTPMethod] = [.get, .head, .post, .put, .patch, .delete, .options],
        allowedHeaders: [String] = ["content-type", "authorization"],
        exposedHeaders: [String] = [],
        allowCredentials: Bool = false,
        maxAge: Int? = nil
    ) {
        self.allowedOrigin = allowedOrigin
        if case .allowList(let origins) = allowedOrigin {
            self.allowListSet = Set(origins)
        }
        else {
            self.allowListSet = []
        }
        self.allowedMethodsHeader = allowedMethods.map(\.rawValue).joined(separator: ", ")
        self.allowedHeadersHeader = allowedHeaders.joined(separator: ", ")
        self.exposedHeadersHeader =
            exposedHeaders.isEmpty ? nil : exposedHeaders.joined(separator: ", ")
        self.maxAgeHeader = maxAge.map(String.init)
        self.allowCredentials = allowCredentials
    }

    /// Answers a preflight directly, or decorates the delegated response with CORS headers.
    public func respond(
        to request: HTTPRequest,
        body: RequestBody,
        context: RequestContext,
        next: any HTTPResponder
    ) async -> ServerResponse {
        let origin = request.headerFields[.origin]
        // A preflight is an OPTIONS request carrying Access-Control-Request-Method (Fetch §4.8).
        if request.method == .options, request.headerFields.contains(.accessControlRequestMethod) {
            var head = HTTPResponse(status: .noContent)
            decorate(&head, origin: origin, preflight: true)
            return ServerResponse(head)
        }
        var response = await next.respond(to: request, body: body, context: context)
        decorate(&response.head, origin: origin, preflight: false)
        return response
    }

    private func decorate(_ head: inout HTTPResponse, origin: String?, preflight: Bool) {
        let resolved = resolveOrigin(for: origin)
        if resolved.varyOnOrigin {
            // The allow-origin value depends on the request `Origin`, so a shared cache MUST key on it
            // — otherwise one origin's response (and its CORS grant) is served to another (CWE-942).
            appendVary(&head, token: "Origin")
        }
        if preflight {
            appendVary(&head, token: "Access-Control-Request-Method")
            appendVary(&head, token: "Access-Control-Request-Headers")
        }
        guard let value = resolved.value else {
            // Denied origin: do not advertise allow-methods/headers/expose-headers.
            return
        }
        _ = head.headerFields.setValue(value, for: .accessControlAllowOrigin)
        if resolved.credentials {
            _ = head.headerFields.setValue("true", for: .accessControlAllowCredentials)
        }
        if preflight {
            _ = head.headerFields.setValue(allowedMethodsHeader, for: .accessControlAllowMethods)
            _ = head.headerFields.setValue(allowedHeadersHeader, for: .accessControlAllowHeaders)
            if let maxAgeHeader {
                _ = head.headerFields.setValue(maxAgeHeader, for: .accessControlMaxAge)
            }
        }
        else if let exposedHeadersHeader {
            _ = head.headerFields.setValue(exposedHeadersHeader, for: .accessControlExposeHeaders)
        }
    }

    /// Resolves the `Access-Control-Allow-Origin` value (or nil to omit it), whether the response
    /// varies by `Origin`, and whether credentials may be granted — failing safe on the dangerous
    /// wildcard-with-credentials combination (CWE-942).
    private func resolveOrigin(
        for origin: String?
    ) -> (value: String?, varyOnOrigin: Bool, credentials: Bool) {
        switch allowedOrigin {
            case .any:
                // A wildcard can never carry credentials (Fetch §3.2.5); reflecting an arbitrary origin
                // with credentials is a total bypass — so `.any` is always a credential-free `*`.
                ("*", false, false)
            case .exact(let value):
                (value, false, allowCredentials)
            case .allowList:
                if let origin, allowListSet.contains(origin) {
                    (origin, true, allowCredentials)
                }
                else {
                    (nil, true, false)
                }
            case .predicate(let allows):
                if let origin, allows(origin) {
                    (origin, true, allowCredentials)
                }
                else {
                    (nil, true, false)
                }
        }
    }

    /// Appends `token` to `Vary` unless it is already present (RFC 9110 §12.5.5).
    private func appendVary(_ head: inout HTTPResponse, token: String) {
        let needle = token.lowercased()
        let alreadyVaries = head.headerFields.values(for: .vary)
            .contains { $0.lowercased().contains(needle) }
        guard !alreadyVaries else {
            return
        }
        _ = head.headerFields.append(token, for: .vary)
    }
}
