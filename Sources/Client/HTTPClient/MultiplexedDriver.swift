//
//  MultiplexedDriver.swift
//  HTTPClient
//
//  Shared protocol for multiplexed HTTP client drivers (HTTP/2 and HTTP/3) so pool selection,
//  shutdown, and capacity tracking share one implementation.
//

internal import HTTPCore

/// Common interface implemented by `HTTP2ClientDriver` and `HTTP3ClientDriver` for pool lookup.
protocol MultiplexedClientDriver: Actor {
    associatedtype StreamID: Sendable, Hashable

    var canOpenStream: Bool { get }
    var activeStreams: Int { get }
    nonisolated var canOpenStreamFast: Bool { get }
    nonisolated var hasActiveStreamsFast: Bool { get }
    /// The HTTP version every stream of this driver speaks.
    nonisolated var httpVersion: HTTPClientProtocol { get }
    /// The TLS version under this driver's connection; `nil` over cleartext.
    nonisolated var tlsVersion: HTTPClientTLSVersion? { get }

    func startStream(
        request: HTTPRequest,
        body: HTTPClientBody
    ) async throws -> (streamID: StreamID, head: MultiplexedStreamHead, channel: PullChunkChannel)
    func cancelStream(_ streamID: StreamID) async
    func close() async
}
