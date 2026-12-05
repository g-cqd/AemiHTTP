//
//  ServerHeaderMiddleware.swift
//  HTTPServer
//
//  A minimal response-decorating middleware: it stamps a `Server` header (RFC 9110 §10.2.4) on every
//  response that does not already carry one. The simplest shape of ``HTTPMiddleware`` — delegate, then
//  adjust the response.
//

public import HTTPCore

/// Adds a `Server` header (RFC 9110 §10.2.4) to responses that lack one.
public struct ServerHeaderMiddleware: ResponseDecoratingMiddleware {
    private let field: HTTPField?

    /// Creates the middleware, advertising `serverName` (default `"HTTP"`).
    public init(_ serverName: String = "HTTP") {
        self.field = HTTPField(name: .server, value: serverName)
    }

    /// Stamps `Server` synchronously when the inner responder did not set it.
    public func decorateResponse(
        _ response: inout ServerResponse,
        request _: HTTPRequest,
        context _: RequestContext
    ) {
        if let field, !response.head.headerFields.contains(.server) {
            response.head.headerFields.append(field)
        }
    }
}
