//
//  WebSocketTunnelSession.swift
//  HTTPServer
//
//  ADR 0020: an open bidirectional raw-byte tunnel to an upstream WebSocket backend.
//

public import HTTPCore

/// An open bidirectional raw-byte tunnel to an upstream WebSocket backend (ADR 0020).
public struct WebSocketTunnelSession: Sendable {
    /// Upstream upgrade response (`101 Switching Protocols` for HTTP/1.1, or `200 OK` with
    /// negotiated `Sec-WebSocket-Protocol` / `Sec-WebSocket-Extensions` for HTTP/2 RFC 8441).
    public let response: HTTPResponse
    /// Initial WebSocket wire octets already read from upstream immediately after the 101 headers.
    public let initialUpstreamBytes: [UInt8]
    /// Reads the next chunk of raw WebSocket wire bytes from upstream (`nil` at EOF).
    public let readFromUpstream: @Sendable () async throws -> [UInt8]?
    /// Writes raw WebSocket wire bytes from the downstream client to upstream.
    public let writeToUpstream: @Sendable ([UInt8]) async throws -> Void
    /// Closes the upstream connection and releases any pool lease (safe to call more than once).
    public let close: @Sendable () async -> Void

    /// Creates a tunnel session wrapping an open upstream connection.
    public init(
        response: HTTPResponse,
        initialUpstreamBytes: [UInt8] = [],
        readFromUpstream: @escaping @Sendable () async throws -> [UInt8]?,
        writeToUpstream: @escaping @Sendable ([UInt8]) async throws -> Void,
        close: @escaping @Sendable () async -> Void
    ) {
        self.response = response
        self.initialUpstreamBytes = initialUpstreamBytes
        self.readFromUpstream = readFromUpstream
        self.writeToUpstream = writeToUpstream
        self.close = close
    }
}
