//
//  StreamingReaderBox.swift
//  HTTPClient
//
//  Actor-isolated holder for `HTTPClientConnection.BodyReaderState` so
//  ``HTTPClientStreamingResponse/next()`` is cleanly `Sendable`.
//

internal import HTTPCore

actor StreamingReaderBox {
    private var state: HTTPClientConnection.BodyReaderState

    init(_ state: HTTPClientConnection.BodyReaderState) {
        self.state = state
    }

    var isComplete: Bool { state.isComplete }

    func next(
        from connection: HTTPClientConnection, limits: HTTPLimits
    ) async throws -> [UInt8]? {
        var current = state
        let chunk = try await connection.pullBodyChunk(&current, limits: limits)
        state = current
        return chunk
    }
}
