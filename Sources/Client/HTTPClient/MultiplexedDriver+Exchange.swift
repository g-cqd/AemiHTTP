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

    /// Streams a response into `handler`, cancelling the stream if `handler` exits early or throws.
    func withStreamingResponse<Result: Sendable>(
        request: HTTPRequest,
        body: HTTPClientBody,
        idleTimeout: Duration?,
        _ handler: (HTTPClientStreamingResponse) async throws -> Result
    ) async throws -> Result {
        let (streamID, head, channel) = try await withIdleDeadline(idleTimeout) {
            try await self.startStream(request: request, body: body)
        }
        let response = HTTPClientStreamingResponse(
            status: head.status,
            headerFields: head.headerFields,
            httpVersion: httpVersion,
            tlsVersion: tlsVersion,
            idleTimeout: idleTimeout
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
