//
//  MultiplexedDriver.swift
//  HTTPClient
//
//  Shared streaming & buffered exchange mechanics for multiplexed HTTP/2 and HTTP/3 client drivers.
//

internal import HTTPCore

/// Final response head returned when a multiplexed HTTP/2 or HTTP/3 stream receives its response headers.
struct MultiplexedStreamHead: Sendable {
    let status: HTTPStatus
    let headerFields: HTTPFields
}

/// Common interface implemented by ``HTTP2ClientDriver`` and ``HTTP3ClientDriver`` so ``HTTPClient``
/// and ``HTTPConnectionPool`` drive both protocols through one code path.
protocol MultiplexedClientDriver: Actor {
    associatedtype StreamID: Sendable, Hashable
    var canOpenStream: Bool { get }
    var activeStreams: Int { get }
    nonisolated var canOpenStreamFast: Bool { get }
    nonisolated var hasActiveStreamsFast: Bool { get }
    func startStream(
        request: HTTPRequest,
        body: HTTPClientBody
    ) async throws -> (streamID: StreamID, head: MultiplexedStreamHead, channel: PullChunkChannel)
    func cancelStream(_ streamID: StreamID) async
    func close() async
}

extension MultiplexedClientDriver {
    /// Performs a complete buffered request/response exchange enforcing `maxBodyBytes`.
    func exchange(
        _ request: HTTPRequest,
        body: [UInt8],
        maxBodyBytes: Int
    ) async throws -> (status: HTTPStatus, headers: HTTPFields, body: [UInt8]) {
        let (streamID, head, channel) = try await startStream(
            request: request,
            body: body.isEmpty ? .empty : .bytes(body)
        )
        var collected: [UInt8] = []
        do {
            while let chunk = try await channel.next() {
                guard collected.count <= maxBodyBytes - chunk.count else {
                    await cancelStream(streamID)
                    throw HTTPClientError.responseTooLarge(limit: maxBodyBytes)
                }
                collected.append(contentsOf: chunk)
            }
        }
        catch {
            await cancelStream(streamID)
            throw error
        }
        return (head.status, head.headerFields, collected)
    }

    /// Streams a response into `handler`, cancelling the stream if `handler` exits early or throws.
    func withStreamingResponse<Result: Sendable>(
        request: HTTPRequest,
        body: HTTPClientBody,
        _ handler: (HTTPClientStreamingResponse) async throws -> Result
    ) async throws -> Result {
        let (streamID, head, channel) = try await startStream(request: request, body: body)
        let response = HTTPClientStreamingResponse(
            status: head.status,
            headerFields: head.headerFields
        ) {
            try await channel.next()
        }
        do {
            let result = try await handler(response)
            if !channel.isComplete {
                await cancelStream(streamID)
            }
            return result
        }
        catch {
            await cancelStream(streamID)
            throw error
        }
    }
}

/// Filters live multiplexed drivers and picks the first one with stream capacity.
///
/// Uses per-driver atomic capacity flags for lock-free, zero-actor-hop selection.
func selectReadyDriverFast<D: MultiplexedClientDriver>(
    from drivers: [D]
) -> (chosen: D?, live: [D]) {
    var live: [D] = []
    var chosen: D?
    for driver in drivers {
        if driver.canOpenStreamFast {
            live.append(driver)
            if chosen == nil { chosen = driver }
        }
        else if driver.hasActiveStreamsFast {
            live.append(driver)
        }
    }
    return (chosen, live)
}
