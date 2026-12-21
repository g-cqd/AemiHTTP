//
//  HTTPSRedirectResponder.swift
//  HTTPProxy
//
//  Gap G10: companion cleartext HTTP responder that redirects every request with `308 Permanent
//  Redirect` to its `https://` equivalent, preserving method, path, and query while sanitizing
//  the incoming `Host` header against header injection (CWE-113) and open-redirect host smuggling.
//

internal import Foundation
public import HTTPCore
public import HTTPServer

/// Redirects every cleartext HTTP request to `https://` on ``httpsPort`` (`308 Permanent Redirect`).
public struct HTTPSRedirectResponder: HTTPResponder, Sendable {
    private let resolveHTTPSPort: @Sendable () -> UInt16
    /// Fallback hostname used if the incoming request lacks a `Host` header.
    public let fallbackHost: String
    /// Optional lowercased hostname allowlist (CWE-601).
    ///
    /// When non-empty, requests whose `Host` is not in `allowedHosts` are rejected with
    /// `421 Misdirected Request` instead of redirecting to an attacker-controlled host.
    public let allowedHosts: Set<String>?

    /// Creates a redirect responder pointing at a fixed `httpsPort`.
    public init(
        httpsPort: UInt16,
        fallbackHost: String = "localhost",
        allowedHosts: Set<String>? = nil
    ) {
        self.resolveHTTPSPort = { httpsPort }
        self.fallbackHost = fallbackHost
        self.allowedHosts = allowedHosts.map { Set($0.map { $0.lowercased() }) }
    }

    /// Creates a redirect responder resolving the target HTTPS port dynamically (useful with port 0).
    public init(
        resolveHTTPSPort: @escaping @Sendable () -> UInt16,
        fallbackHost: String = "localhost",
        allowedHosts: Set<String>? = nil
    ) {
        self.resolveHTTPSPort = resolveHTTPSPort
        self.fallbackHost = fallbackHost
        self.allowedHosts = allowedHosts.map { Set($0.map { $0.lowercased() }) }
    }

    /// Answers `request` with `308 Permanent Redirect` to `https://<host>[:port]<path>`,
    /// `400 Bad Request` if the incoming `Host` header is malformed, or `421 Misdirected Request`
    /// when `allowedHosts` is configured and does not contain the incoming host (CWE-601).
    public func respond(
        to request: HTTPRequest,
        body _: RequestBody,
        context _: RequestContext
    ) async -> ServerResponse {
        let rawHost = request.headerFields[.host] ?? request.authority ?? fallbackHost
        guard let hostOnly = Self.extractSafeHost(from: rawHost) else {
            return ServerResponse(HTTPResponse(status: .badRequest))
        }
        if let allowedHosts, !allowedHosts.isEmpty, !allowedHosts.contains(hostOnly.lowercased()) {
            return ServerResponse(HTTPResponse(status: .misdirectedRequest))
        }
        let targetPort = resolveHTTPSPort()
        let authority = targetPort == 443 ? hostOnly : "\(hostOnly):\(targetPort)"
        let path = request.path.hasPrefix("/") ? request.path : "/\(request.path)"
        let location = "https://\(authority)\(path)"
        var headers = HTTPFields()
        _ = headers.setValue(location, for: .location)
        _ = headers.setValue("0", for: .contentLength)
        return ServerResponse(HTTPResponse(status: .permanentRedirect, headerFields: headers))
    }

    /// Strips any port from `rawHost` and rejects whitespace, control bytes, `@`, `/`, `\`, `?`, `#`.
    static func extractSafeHost(from rawHost: String) -> String? {
        let trimmed = rawHost.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty, trimmed.count <= 255 else {
            return nil
        }
        for byte in trimmed.utf8
        where byte <= 0x20 || byte >= 0x7F || byte == 0x2F || byte == 0x5C || byte == 0x40
            || byte == 0x3F || byte == 0x23
        {
            return nil
        }
        // IPv6 literal in brackets: `[::1]` or `[::1]:8080`.
        if trimmed.hasPrefix("[") {
            guard let close = trimmed.firstIndex(of: "]") else {
                return nil
            }
            return String(trimmed[...close])
        }
        if let colon = trimmed.lastIndex(of: ":") {
            let hostPart = String(trimmed[..<colon])
            return hostPart.isEmpty ? nil : hostPart
        }
        return trimmed
    }
}
