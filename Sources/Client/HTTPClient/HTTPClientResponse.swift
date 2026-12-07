//
//  HTTPClientResponse.swift
//  HTTPClient
//

public import HTTPCore

/// A complete, content-decoded HTTP response.
public struct HTTPClientResponse: Sendable, Equatable {
    /// The final response status (after any followed redirects).
    public let status: HTTPStatus
    /// The final response header fields.
    public let headerFields: HTTPFields
    /// The response body with any `Content-Encoding` removed.
    public let body: [UInt8]
    /// The HTTP version that carried the final response (HTTP/1.0 reports as HTTP/1.1).
    public let httpVersion: HTTPClientProtocol
    /// The TLS version of the connection that carried it; `nil` over cleartext.
    public let tlsVersion: HTTPClientTLSVersion?

    /// Creates a response.
    public init(
        status: HTTPStatus,
        headerFields: HTTPFields,
        body: [UInt8],
        httpVersion: HTTPClientProtocol = .http1_1,
        tlsVersion: HTTPClientTLSVersion? = nil
    ) {
        self.status = status
        self.headerFields = headerFields
        self.body = body
        self.httpVersion = httpVersion
        self.tlsVersion = tlsVersion
    }
}
