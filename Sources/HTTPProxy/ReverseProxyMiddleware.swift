//
//  ReverseProxyMiddleware.swift
//  HTTPProxy
//
//  Middleware wrapper around ``ReverseProxyResponder``: forwards requests whose path starts with
//  `pathPrefix` to the configured upstream(s) and delegates every other request to `next`.
//  Allows an AemiHTTP server to serve local routes and proxy selected subtrees side by side.
//

public import HTTPCore
public import HTTPServer

/// Proxies matching path prefixes to an upstream backend while delegating all other paths to `next`.
public struct ReverseProxyMiddleware: HTTPMiddleware {
    private let pathPrefix: String
    private let proxy: ReverseProxyResponder

    /// Creates a path-scoped reverse proxy middleware.
    ///
    /// - Parameters:
    ///   - pathPrefix: prefix to match (e.g. `"/api"` matches `"/api"` and `"/api/..."`, not `"/apiv2"`).
    ///   - proxy: configured ``ReverseProxyResponder`` handling matched requests.
    public init(pathPrefix: String, proxy: ReverseProxyResponder) {
        self.pathPrefix = pathPrefix
        self.proxy = proxy
    }

    /// Forwards matching paths to `proxy` and delegates non-matching paths to `next`.
    public func respond(
        to request: HTTPRequest,
        body: RequestBody,
        context: RequestContext,
        next: any HTTPResponder
    ) async -> ServerResponse {
        guard matches(request.path) else {
            return await next.respond(to: request, body: body, context: context)
        }
        return await proxy.respond(to: request, body: body, context: context)
    }

    private func matches(_ path: String) -> Bool {
        guard path.hasPrefix(pathPrefix) else {
            return false
        }
        if path.count == pathPrefix.count || pathPrefix == "/" {
            return true
        }
        let nextChar = path[path.index(path.startIndex, offsetBy: pathPrefix.count)]
        return nextChar == "/" || nextChar == "?"
    }
}
