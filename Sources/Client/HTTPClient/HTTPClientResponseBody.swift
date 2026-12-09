//
//  HTTPClientResponseBody.swift
//  HTTPClient
//
//  An incremental response-body stream returned inside ``HTTPClient/withResponse(_:body:_:)``.
//  Chunks arrive directly off the connection's decrypted/cleartext framing decoder (Content-Length,
//  chunked, or close-delimited) without buffering the whole response in RAM.
//

public import HTTPCore

/// A streamed HTTP response passed to the scoped handler of ``HTTPClient/withResponse(_:body:_:)``.
///
/// The underlying pooled connection is leased for the duration of the scope: if the handler drains
/// the body to EOF, the connection returns cleanly to the keep-alive pool; if the handler exits
/// early or throws, the connection is closed so no unread bytes poison a future request.
public struct HTTPClientStreamingResponse: Sendable {
    /// The HTTP status code.
    public let status: HTTPStatus
    /// The response header fields.
    public let headerFields: HTTPFields
    /// The HTTP version carrying this response (HTTP/1.0 reports as HTTP/1.1).
    public let httpVersion: HTTPClientProtocol
    /// The TLS version of the connection carrying it; `nil` over cleartext.
    public let tlsVersion: HTTPClientTLSVersion?
    /// Pulls the next body chunk, or returns `nil` at EOF.
    private let nextChunk: @Sendable () async throws -> [UInt8]?
    /// The longest one ``next()`` may wait for the server (``HTTPClientConfiguration/streamIdleTimeout``).
    private let idleTimeout: Duration?

    init(
        status: HTTPStatus,
        headerFields: HTTPFields,
        httpVersion: HTTPClientProtocol,
        tlsVersion: HTTPClientTLSVersion?,
        idleTimeout: Duration?,
        nextChunk: @escaping @Sendable () async throws -> [UInt8]?
    ) {
        self.status = status
        self.headerFields = headerFields
        self.httpVersion = httpVersion
        self.tlsVersion = tlsVersion
        self.idleTimeout = idleTimeout
        self.nextChunk = nextChunk
    }

    /// Reads the next chunk of the response body, or `nil` when the body is complete.
    ///
    /// Throws ``HTTPClientError/timedOut`` when the server sends nothing for the configured
    /// ``HTTPClientConfiguration/streamIdleTimeout``.
    public func next() async throws -> [UInt8]? {
        try await withIdleDeadline(idleTimeout, nextChunk)
    }

    /// Collects the remaining body into a single byte array (bounded by `maxBytes`).
    public func collect(maxBytes: Int = 64 * 1_024 * 1_024) async throws -> [UInt8] {
        try await collectStreamingBody(maxBytes: maxBytes, next: next)
    }
}

/// Drains chunks from `next` into a single byte array up to `maxBytes`.
func collectStreamingBody(
    maxBytes: Int,
    next: () async throws -> [UInt8]?
) async throws -> [UInt8] {
    var collected: [UInt8] = []
    while let chunk = try await next() {
        guard collected.count <= maxBytes - chunk.count else {
            throw HTTPClientError.responseTooLarge(limit: maxBytes)
        }
        collected.append(contentsOf: chunk)
    }
    return collected
}
