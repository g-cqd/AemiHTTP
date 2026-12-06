//
//  HTTPClientSeam.swift
//  HTTPClientSeam
//
//  Lightweight streaming HTTP request/response/transport seam shared by higher-level clients
//  (`AemiMCP`, `Ask`, etc.) without pulling in sockets or TLS implementations.
//

#if canImport(FoundationEssentials)
    public import FoundationEssentials
#else
    public import Foundation
#endif

/// Outbound HTTP request description for streaming HTTP client seams.
public struct StreamingHTTPRequest: Sendable, Equatable {
    /// Destination URL.
    public var url: URL
    /// HTTP method (`"GET"`, `"POST"`, …).
    public var method: String
    /// Ordered header fields.
    public var headers: [(name: String, value: String)]
    /// Request body bytes.
    public var body: [UInt8]
    /// Whether HTTP redirects may be followed (`false` on credentialed and OAuth endpoints).
    public var allowsRedirects: Bool

    /// Creates a streaming HTTP request.
    public init(
        url: URL,
        method: String,
        headers: [(name: String, value: String)],
        body: [UInt8],
        allowsRedirects: Bool = true
    ) {
        self.url = url
        self.method = method
        self.headers = headers
        self.body = body
        self.allowsRedirects = allowsRedirects
    }

    /// Compares two requests including ordered header fields.
    public static func == (lhs: Self, rhs: Self) -> Bool {
        (lhs.url, lhs.method, lhs.body, lhs.allowsRedirects)
            == (rhs.url, rhs.method, rhs.body, rhs.allowsRedirects)
            && lhs.headers.elementsEqual(rhs.headers) {
                $0.name == $1.name && $0.value == $1.value
            }
    }
}
