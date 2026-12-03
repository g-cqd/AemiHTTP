//
//  JSONResponse.swift
//  HTTPServer
//
//  Strongly-typed `Encodable` response wrapper encoding directly through `AemiJSONBodyEncoder`.
//

public import HTTPCore

/// Wraps any `Encodable & Sendable` value as an `application/json; charset=utf-8` response.
public struct JSONResponse<Value: Encodable & Sendable>: HTTPResponseConvertible {
    /// HTTP status code (defaults to `200 OK`).
    public let status: HTTPStatus
    /// Encodable payload.
    public let value: Value

    /// Creates a JSON response with `status` and `value`.
    public init(_ value: Value, status: HTTPStatus = .ok) {
        self.status = status
        self.value = value
    }

    /// Encodes `value` via ``AemiJSONBodyEncoder``, falling back to `500` if encoding throws.
    public func makeServerResponse() -> ServerResponse {
        let encoder = AemiJSONBodyEncoder<Value>()
        do {
            let bytes = try encoder.encode(value)
            var fields = HTTPFields()
            _ = fields.setValue(encoder.contentType, for: .contentType)
            return ServerResponse(HTTPResponse(status: status, headerFields: fields), body: bytes)
        }
        catch {
            return ServerResponse(HTTPResponse(status: .internalServerError))
        }
    }
}
