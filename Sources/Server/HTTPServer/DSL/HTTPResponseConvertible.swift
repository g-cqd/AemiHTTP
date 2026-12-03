//
//  HTTPResponseConvertible.swift
//  HTTPServer
//
//  Allows declarative DSL route handlers to return strongly-typed Swift values (`String`,
//  `ServerResponse`, `HTTPStatus`, `JSONResponse<T>`, `ProblemDetails`) directly without
//  boilerplate `ServerResponse(HTTPResponse(...), body: Array(...))` ceremony.
//

public import HTTPCore

/// Any value that converts cleanly into an outgoing ``ServerResponse``.
public protocol HTTPResponseConvertible: Sendable {
    /// Materializes the HTTP response.
    func makeServerResponse() -> ServerResponse
}

extension ServerResponse: HTTPResponseConvertible {
    /// Returns `self` unchanged.
    public func makeServerResponse() -> ServerResponse { self }
}

extension String: HTTPResponseConvertible {
    /// Returns `200 OK` with `text/plain; charset=utf-8`.
    public func makeServerResponse() -> ServerResponse {
        var fields = HTTPFields()
        _ = fields.setValue(HTTPMediaType.plainText.description, for: .contentType)
        return ServerResponse(HTTPResponse(status: .ok, headerFields: fields), body: Array(utf8))
    }
}

extension HTTPStatus: HTTPResponseConvertible {
    /// Returns an empty response carrying `self` as the status code.
    public func makeServerResponse() -> ServerResponse {
        ServerResponse(HTTPResponse(status: self))
    }
}

extension ProblemDetails: HTTPResponseConvertible {
    /// Encodes `self` as RFC 9457 `application/problem+json`.
    public func makeServerResponse() -> ServerResponse {
        let httpStatus = status.flatMap(HTTPStatus.init(code:)) ?? .internalServerError
        return ServerResponse.problem(self, status: httpStatus)
    }
}
