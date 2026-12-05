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
    public static func == (lhs: StreamingHTTPRequest, rhs: StreamingHTTPRequest) -> Bool {
        (lhs.url, lhs.method, lhs.body, lhs.allowsRedirects)
            == (rhs.url, rhs.method, rhs.body, rhs.allowsRedirects)
            && lhs.headers.elementsEqual(rhs.headers) {
                $0.name == $1.name && $0.value == $1.value
            }
    }
}

/// Errors raised while reading a ``StreamingHTTPResponse``.
public enum StreamingHTTPTransportError: Error, Sendable, Equatable {
    case failed(String)
    case bodyTooLarge(limit: Int)
}

/// Inbound HTTP response whose body streams as byte chunks.
public struct StreamingHTTPResponse: Sendable {
    /// HTTP status code.
    public let status: Int
    /// Lowercased header map.
    public let headers: [String: String]
    /// Body byte-chunk stream.
    public let body: AsyncThrowingStream<[UInt8], any Error>

    /// Creates a streaming HTTP response.
    public init(
        status: Int,
        headers: [String: String] = [:],
        body: AsyncThrowingStream<[UInt8], any Error>
    ) {
        self.status = status
        self.headers = headers
        self.body = body
    }

    /// Collects the entire body up to `limit` bytes.
    public func collect(limit: Int = 1 << 20) async throws -> [UInt8] {
        var bytes: [UInt8] = []
        for try await chunk in body {
            bytes += chunk
            guard bytes.count <= limit else {
                throw StreamingHTTPTransportError.bodyTooLarge(limit: limit)
            }
        }
        return bytes
    }
}

/// Outbound streaming HTTP transport seam.
public protocol StreamingHTTPTransport: Sendable {
    /// Sends `request` and returns its streaming response.
    func send(_ request: StreamingHTTPRequest) async throws -> StreamingHTTPResponse
}
