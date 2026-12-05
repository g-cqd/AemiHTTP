//
//  HTTP2ClientDriver.swift
//  HTTPClient
//
//  Multiplexed async HTTP/2 client connection driver (RFC 9113). Owns one ``HTTPClientConnection``
//  whose TLS ALPN negotiated `"h2"` and one sans-I/O ``HTTP2ClientConnection``. A single background
//  read pump feeds decrypted octets into the state machine and dispatches response headers / chunks /
//  EOF / RST_STREAM / GOAWAY to per-stream waiters, while concurrent callers open streams, push
//  request body chunks, and stream response bodies without head-of-line blocking each other.
//

internal import HTTP2
internal import HTTPCore

/// A multiplexed, concurrently shared HTTP/2 connection to one origin.
actor HTTP2ClientDriver {
    struct StreamHead: Sendable {
        let status: HTTPStatus
        let headerFields: HTTPFields
    }

    private struct StreamState {
        var headContinuation: CheckedContinuation<StreamHead, any Error>?
        var channel: PullChunkChannel
        var receivedHead: StreamHead?
        var finished = false
    }

    let origin: HTTPOrigin
    private let connection: HTTPClientConnection
    private var engine: HTTP2ClientConnection
    private var streams: [HTTP2StreamID: StreamState] = [:]
    private var pumpTask: Task<Void, Never>?
    private var isClosed = false
    private var terminalError: any Error = HTTPClientError.connectionClosed

    init(origin: HTTPOrigin, connection: HTTPClientConnection, limits: HTTPLimits) {
        self.origin = origin
        self.connection = connection
        self.engine = HTTP2ClientConnection(limits: limits)
    }

    /// Sends the RFC 9113 client preface + initial SETTINGS and starts the background read loop.
    func start() async throws {
        let initialBytes = engine.outboundBytes()
        if !initialBytes.isEmpty {
            try await connection.write(initialBytes)
        }
        let leftover = await connection.drainPlaintext()
        if !leftover.isEmpty {
            try await feedInbound(leftover)
        }
        pumpTask = Task { [weak self] in
            await self?.readLoop()
        }
    }

    /// Whether this connection can accept another concurrent stream right now.
    var canOpenStream: Bool {
        !isClosed && engine.canOpenStream
    }

    /// Number of currently active streams.
    var activeStreams: Int {
        streams.count
    }

    /// Performs a complete buffered HTTP/2 request/response exchange on a newly allocated stream.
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

    /// Opens an HTTP/2 stream, transmits `request` + `body` (buffered or streamed), and suspends
    /// until the server's final response headers arrive.
    func startStream(
        request: HTTPRequest,
        body: HTTPClientBody
    ) async throws -> (
        streamID: HTTP2StreamID,
        head: StreamHead,
        channel: PullChunkChannel
    ) {
        guard !isClosed, engine.canOpenStream else {
            throw HTTPClientError.connectionClosed
        }
        let channel = PullChunkChannel()
        let streamID: HTTP2StreamID
        switch body {
            case .empty:
                streamID = try engine.sendRequest(request, body: [], endStream: true)
            case .bytes(let bytes):
                streamID = try engine.sendRequest(request, body: bytes, endStream: true)
            case .stream:
                streamID = try engine.sendRequest(request, body: [], endStream: false)
        }
        streams[streamID] = StreamState(
            headContinuation: nil,
            channel: channel
        )
        try await flushOutbound()

        // If body is streamed, pump upload chunks concurrently so response headers can arrive mid-upload.
        var uploadTask: Task<Void, any Error>?
        if case .stream(_, let source) = body {
            uploadTask = Task {
                for try await chunk in source {
                    try await self.sendStreamData(
                        streamID: streamID, bytes: chunk, endStream: false)
                }
                try await self.sendStreamData(streamID: streamID, bytes: [], endStream: true)
            }
        }

        let head: StreamHead = try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                guard var state = streams[streamID] else {
                    continuation.resume(throwing: terminalError)
                    return
                }
                if let already = state.receivedHead {
                    continuation.resume(returning: already)
                    return
                }
                if state.finished {
                    continuation.resume(throwing: terminalError)
                    return
                }
                state.headContinuation = continuation
                streams[streamID] = state
            }
        } onCancel: {
            uploadTask?.cancel()
            Task { await self.cancelStream(streamID) }
        }
        if let uploadTask {
            Task {
                do { try await uploadTask.value }
                catch { await self.cancelStream(streamID) }
            }
        }
        return (streamID, head, channel)
    }

    /// Cancels `streamID` with `RST_STREAM(CANCEL)` and flushes it.
    func cancelStream(_ streamID: HTTP2StreamID) async {
        guard let state = streams.removeValue(forKey: streamID) else { return }
        state.headContinuation?.resume(throwing: HTTPClientError.cancelled)
        state.channel.finish(throwing: HTTPClientError.cancelled)
        engine.cancelStream(streamID, code: .cancel)
        try? await flushOutbound()
    }

    /// Sends graceful `GOAWAY` and tears down the underlying connection.
    func close() async {
        guard !isClosed else { return }
        isClosed = true
        pumpTask?.cancel()
        engine.beginShutdown()
        let bye = engine.outboundBytes()
        if !bye.isEmpty {
            try? await connection.write(bye)
        }
        failAllStreams(with: HTTPClientError.connectionClosed)
        await connection.close()
    }

    // MARK: - Private I/O pump

    private func sendStreamData(
        streamID: HTTP2StreamID, bytes: [UInt8], endStream: Bool
    ) async throws {
        guard !isClosed, streams[streamID] != nil else { throw HTTPClientError.connectionClosed }
        try engine.sendData(streamID: streamID, bytes: bytes, endStream: endStream)
        try await flushOutbound()
    }

    private func flushOutbound() async throws {
        let out = engine.outboundBytes()
        if !out.isEmpty {
            try await connection.write(out)
        }
    }

    private func readLoop() async {
        while !isClosed, !Task.isCancelled {
            do {
                let gotMore = try await connection.readMore()
                let chunk = await connection.drainPlaintext()
                if !chunk.isEmpty {
                    try await feedInbound(chunk)
                }
                if !gotMore {
                    failAllStreams(with: HTTPClientError.connectionClosed)
                    isClosed = true
                    await connection.close()
                    return
                }
            }
            catch {
                failAllStreams(with: error)
                isClosed = true
                await connection.close()
                return
            }
        }
    }

    private func feedInbound(_ bytes: [UInt8]) async throws {
        let events = try engine.receive(bytes)
        try await flushOutbound()
        for event in events {
            switch event {
                case .responseHead(let id, let status, let headers):
                    guard var state = streams[id] else { continue }
                    let head = StreamHead(status: status, headerFields: headers)
                    state.receivedHead = head
                    let cont = state.headContinuation
                    state.headContinuation = nil
                    streams[id] = state
                    cont?.resume(returning: head)

                case .informational:
                    // Ignore 1xx informational blocks (final response HEADERS follows).
                    break

                case .responseData(let id, let chunk):
                    streams[id]?.channel.push(chunk)

                case .responseTrailers:
                    break

                case .responseEnd(let id):
                    guard let state = streams.removeValue(forKey: id) else { continue }
                    state.headContinuation?
                        .resume(
                            throwing: HTTPClientError.malformedResponse(
                                "HTTP/2 stream ended before headers"))
                    state.channel.finish()

                case .streamReset(let id, let code):
                    guard let state = streams.removeValue(forKey: id) else { continue }
                    let err = HTTPClientError.malformedResponse("HTTP/2 stream reset: \(code)")
                    state.headContinuation?.resume(throwing: err)
                    state.channel.finish(throwing: err)

                case .goAway(let lastID, _):
                    // Streams above `lastID` were never processed by the server; fail them so callers can retry.
                    let unprocessed = streams.keys.filter { $0.rawValue > lastID.rawValue }
                    for id in unprocessed {
                        if let state = streams.removeValue(forKey: id) {
                            state.headContinuation?
                                .resume(throwing: HTTPClientError.connectionClosed)
                            state.channel.finish(throwing: HTTPClientError.connectionClosed)
                        }
                    }
            }
        }
    }

    private func failAllStreams(with error: any Error) {
        terminalError = error
        let pending = streams
        streams.removeAll()
        for (_, state) in pending {
            state.headContinuation?.resume(throwing: error)
            state.channel.finish(throwing: error)
        }
    }
}
