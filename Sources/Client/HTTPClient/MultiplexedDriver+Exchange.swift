//
//  MultiplexedDriver+Exchange.swift
//  HTTPClient
//

internal import HTTPCore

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
}
