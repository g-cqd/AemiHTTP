//
//  AllowedHostsMiddleware.swift
//  HTTPServer
//
//  Defends against Host-header poisoning, cache poisoning, and DNS rebinding attacks by rejecting
//  requests whose effective authority (RFC 9110 `Host` / HTTP/2 `:authority`) is not in an
//  explicit allow-list.
//

public import HTTPCore

/// Rejects requests whose `Host` / `:authority` is outside an explicit allow-list (`421` / `400`).
public struct AllowedHostsMiddleware: HTTPMiddleware {
    private let exactHosts: Set<String>
    private let wildcardSuffixes: [String]
    private let rejectionStatus: HTTPStatus

    /// Creates the allow-list.
    ///
    /// Entries are matched ASCII case-insensitively with any port stripped unless an entry includes
    /// an explicit `:port`. Leading `"*."` entries (e.g. `"*.example.com"`) match any single or
    /// nested subdomain of `example.com`, not the apex itself.
    public init(
        allowedHosts: [String],
        rejectionStatus: HTTPStatus = .misdirectedRequest
    ) {
        var exact: Set<String> = []
        var wildcards: [String] = []
        for entry in allowedHosts {
            let lower = entry.lowercased()
            if lower.hasPrefix("*."), lower.count > 2 {
                wildcards.append(String(lower.dropFirst(1)))  // ".example.com"
            }
            else if !lower.isEmpty {
                exact.insert(lower)
            }
        }
        self.exactHosts = exact
        self.wildcardSuffixes = wildcards
        self.rejectionStatus = rejectionStatus
    }

    /// Delegates when the request authority matches `allowedHosts`, else returns `rejectionStatus`.
    public func respond(
        to request: HTTPRequest,
        body: RequestBody,
        context: RequestContext,
        next: any HTTPResponder
    ) async -> ServerResponse {
        guard let authority = request.effectiveAuthority?.lowercased(),
            isAllowed(authority)
        else {
            return ServerResponse(HTTPResponse(status: rejectionStatus))
        }
        return await next.respond(to: request, body: body, context: context)
    }

    private func isAllowed(_ authority: String) -> Bool {
        if exactHosts.contains(authority) {
            return true
        }
        let hostOnly = Self.stripPort(authority)
        if exactHosts.contains(hostOnly) {
            return true
        }
        return wildcardSuffixes.contains { suffix in
            hostOnly.hasSuffix(suffix) && hostOnly.count > suffix.count
        }
    }

    private static func stripPort(_ authority: String) -> String {
        if authority.hasPrefix("[") {
            if let close = authority.firstIndex(of: "]") {
                return String(authority[...close])
            }
            return authority
        }
        if let colon = authority.lastIndex(of: ":") {
            return String(authority[..<colon])
        }
        return authority
    }
}
