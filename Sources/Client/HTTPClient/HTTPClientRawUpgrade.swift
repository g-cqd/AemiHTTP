//
//  HTTPClientRawUpgrade.swift
//  HTTPClient
//
//  ADR 0020: an open, unpooled HTTP/1.1 connection that switched protocols via `101`.
//

public import HTTPCore

/// An open, unpooled HTTP/1.1 connection that switched protocols via `101 Switching Protocols`.
public struct HTTPClientRawUpgrade: Sendable {
    /// The upstream `101 Switching Protocols` response head.
    public let response: HTTPResponse
    /// Any raw octets already read from the connection immediately after the `101` header section.
    public let initialBytes: [UInt8]
    private let connection: HTTPClientConnection

    init(response: HTTPResponse, initialBytes: [UInt8], connection: HTTPClientConnection) {
        self.response = response
        self.initialBytes = initialBytes
        self.connection = connection
    }

    /// Reads the next raw chunk from the upgraded connection, or `nil` at EOF.
    public func read() async throws -> [UInt8]? {
        try await connection.readRawChunk()
    }

    /// Writes raw bytes to the upgraded connection.
    public func write(_ bytes: [UInt8]) async throws {
        try await connection.write(bytes)
    }

    /// Aborts and closes the upgraded connection.
    public func close() async {
        connection.abort()
        await connection.close()
    }
}
