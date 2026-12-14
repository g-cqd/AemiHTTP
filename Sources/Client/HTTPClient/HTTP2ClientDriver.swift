internal import Contracts
internal import HTTP2
internal import HTTPCore
internal import Synchronization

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

/// A multiplexed, concurrently shared HTTP/2 connection to one origin.
actor HTTP2ClientDriver: MultiplexedClientDriver {
    typealias StreamID = HTTP2StreamID

    private struct StreamState {
        var headContinuation: CheckedContinuation<MultiplexedStreamHead, any Error>?
        var channel: PullChunkChannel
        var receivedHead: MultiplexedStreamHead?
        /// Whether ``startStream(request:body:)`` has yet to wait for the head.
        ///
        /// The whole response can arrive while it waits to flush; the stream's outcome is then kept
        /// for it here.
        var startPending = true
        /// The stream ended or was reset; ``failure`` says why when no head came first.
        var finished = false
        var failure: (any Error)?
    }

    let origin: HTTPOrigin
    private let connection: HTTPClientConnection
    private var engine: HTTP2ClientConnection
    private var streams: [HTTP2StreamID: StreamState] = [:]
    private var pumpTask: Task<Void, Never>?
    private var isClosed = false
    private let fastCanOpen = Atomic<Bool>(true)
    private let fastActiveCount = Atomic<Int>(0)

    nonisolated var canOpenStreamFast: Bool { fastCanOpen.load(ordering: .relaxed) }
    nonisolated var hasActiveStreamsFast: Bool { fastActiveCount.load(ordering: .relaxed) > 0 }
    nonisolated var httpVersion: HTTPClientProtocol { .http2 }
    nonisolated var tlsVersion: HTTPClientTLSVersion? { connection.tlsVersion }

    private func syncFastFlags() {
        fastCanOpen.store(
            canOpenMultiplexedStream(isClosed: isClosed, engineCanOpen: engine.canOpenStream),
            ordering: .relaxed
        )
        fastActiveCount.store(streams.count, ordering: .relaxed)
    }

    private var terminalError: any Error = HTTPClientError.connectionClosed

    private var flushBusy = false
    private var flushWaiters: [CheckedContinuation<Void, Never>] = []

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
        canOpenMultiplexedStream(isClosed: isClosed, engineCanOpen: engine.canOpenStream)
    }

    /// Number of currently active streams.
    var activeStreams: Int {
        streams.count
    }

    /// Opens an HTTP/2 stream, transmits `request` + `body` (buffered or streamed), and suspends
    /// until the server's final response headers arrive.
    func startStream(
        request: HTTPRequest,
        body: HTTPClientBody
    ) async throws -> (
        streamID: HTTP2StreamID,
        head: MultiplexedStreamHead,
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
        syncFastFlags()
        try await flushOutbound()

        // If body is streamed, pump upload chunks concurrently so response headers can arrive mid-upload.
        var uploadTask: Task<Void, any Error>?
        if case .stream(_, let source) = body {
            uploadTask = Task {
                for try await chunk in source {
                    try await self.sendStreamData(
                        streamID: streamID, bytes: chunk, endStream: false
                    )
                }
                try await self.sendStreamData(streamID: streamID, bytes: [], endStream: true)
            }
        }

        let head: MultiplexedStreamHead = try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                guard var state = streams[streamID] else {
                    continuation.resume(throwing: terminalError)
                    return
                }
                state.startPending = false
                // A stream that ended while this call waited to flush was kept for it: collect it.
                if state.finished {
                    streams.removeValue(forKey: streamID)
                }
                else {
                    streams[streamID] = state
                }
                if let already = state.receivedHead {
                    continuation.resume(returning: already)
                    return
                }
                if state.finished {
                    continuation.resume(throwing: state.failure ?? terminalError)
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
        syncFastFlags()
        return (streamID, head, channel)
    }

    /// Cancels `streamID` with `RST_STREAM(CANCEL)` and flushes it.
    func cancelStream(_ streamID: HTTP2StreamID) async {
        guard let state = streams.removeValue(forKey: streamID) else {
            return
        }
        state.headContinuation?.resume(throwing: HTTPClientError.cancelled)
        state.channel.finish(throwing: HTTPClientError.cancelled)
        engine.cancelStream(streamID, code: .cancel)
        syncFastFlags()
        try? await flushOutbound()
    }

    /// Sends graceful `GOAWAY` and tears down the underlying connection.
    func close() async {
        guard !isClosed else {
            return
        }
        isClosed = true
        failAllStreams(with: HTTPClientError.connectionClosed)
        let pump = pumpTask
        pumpTask = nil
        pump?.cancel()
        engine.beginShutdown()
        let bye = engine.outboundBytes()
        if !bye.isEmpty {
            try? await connection.write(bye)
        }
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

    /// Serializes frame flushing so HTTP/2 stream IDs and HPACK dynamic-table updates always
    /// reach `connection.write` in strict FIFO encoding order (RFC 9113 §5.1.1 / RFC 7541).
    ///
    /// Any write failure (including task cancellation that tears down the shared transport) invalidates
    /// the wire stream and HPACK dynamic table, so the driver immediately transitions to closed and
    /// clears `fastCanOpen` so ``HTTPConnectionPool`` evicts it instead of reusing a dead connection.
    @Proof(.realizes, .tla("HTTP2DriverLifecycle!WriteFailureEvictsDriver"))
    private func flushOutbound() async throws {
        while flushBusy {
            await withCheckedContinuation { flushWaiters.append($0) }
        }
        guard !isClosed else {
            throw terminalError
        }
        flushBusy = true
        defer {
            flushBusy = false
            if !flushWaiters.isEmpty { flushWaiters.removeFirst().resume() }
        }
        while true {
            let out = engine.outboundBytes()
            if out.isEmpty {
                return
            }
            do {
                try await connection.write(out)
            }
            catch {
                await handleTransportFailure(error)
                throw error
            }
        }
    }

    /// Marks the driver closed, fails every active stream, clears lock-free pool capacity flags,
    /// cancels the background read pump, and tears down the underlying transport.
    @Proof(.realizes, .tla("HTTP2DriverLifecycle!WriteFailureEvictsDriver"))
    @Proof(.realizes, .tla("HTTP2DriverLifecycle!NoLeakedStreamsOnClose"))
    private func handleTransportFailure(_ error: any Error) async {
        let alreadyClosed = isClosed
        isClosed = true
        let streamError: any Error =
            (error is CancellationError) ? HTTPClientError.connectionClosed : error
        failAllStreams(with: streamError)
        let pump = pumpTask
        pumpTask = nil
        pump?.cancel()
        if !alreadyClosed {
            connection.abort()
            await connection.close()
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
                    await handleTransportFailure(HTTPClientError.connectionClosed)
                    return
                }
            }
            catch {
                await handleTransportFailure(error)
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
                    let head = MultiplexedStreamHead(status: status, headerFields: headers)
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
                    let headless = HTTPClientError.malformedResponse(
                        "HTTP/2 stream ended before headers"
                    )
                    end(id, failure: headless) { $0.finish() }

                case .streamReset(let id, let code):
                    let err = HTTPClientError.malformedResponse("HTTP/2 stream reset: \(code)")
                    end(id, failure: err) { $0.finish(throwing: err) }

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
        syncFastFlags()
    }

    /// Ends stream `id`: finishes its channel, then fails a head still awaited with `failure`, or
    /// keeps the stream, head or `failure`, for a ``startStream(request:body:)`` yet to wait on it.
    private func end(
        _ id: HTTP2StreamID,
        failure: any Error,
        finishing finish: (PullChunkChannel) -> Void
    ) {
        guard var state = streams[id] else {
            return
        }
        finish(state.channel)
        guard !state.startPending else {
            state.finished = true
            if state.receivedHead == nil { state.failure = failure }
            streams[id] = state
            return
        }
        streams.removeValue(forKey: id)
        state.headContinuation?.resume(throwing: failure)
    }

    private func failAllStreams(with error: any Error) {
        terminalError = error
        let pending = streams
        streams.removeAll()
        syncFastFlags()
        for (_, state) in pending {
            state.headContinuation?.resume(throwing: error)
            state.channel.finish(throwing: error)
        }
    }
}
