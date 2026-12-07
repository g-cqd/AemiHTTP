//
//  HTTPClient+Proxy.swift
//  HTTPClient
//
//  The request an HTTP proxy receives when it carries `http` itself rather than a tunnel:
//  absolute-form (RFC 9112 §3.2.2), with the proxy's credentials (RFC 9110 §11.7.2).
//

internal import HTTPCore
internal import HTTPTransport

extension HTTPClient {
    /// `request` in absolute-form, with `Proxy-Authorization`, when it goes to an HTTP proxy that
    /// way; unchanged otherwise.
    func proxied(_ request: HTTPRequest, origin: HTTPOrigin) async throws -> HTTPRequest {
        guard !pool.router.isDirect else {
            return request
        }
        let route = try await pool.router.route(for: origin)
        guard
            HTTPClientConnection.usesAbsoluteForm(
                origin,
                via: route,
                addressFilter: configuration.connectAddressFilter
            ),
            let route
        else {
            return request
        }
        var fields = request.headerFields
        if let user = route.username, let proxyAuthorization = HTTPFieldName("proxy-authorization")
        {
            let token = Base64.encode(
                Array("\(user):\(route.password ?? "")".utf8),
                alphabet: .standard,
                padded: true
            )
            _ = fields.setValue("Basic \(token)", for: proxyAuthorization)
        }
        return HTTPRequest(
            method: request.method,
            scheme: request.scheme,
            authority: request.authority,
            path: "http://\(origin.hostHeader)\(request.path)",
            headerFields: fields
        )
    }
}
