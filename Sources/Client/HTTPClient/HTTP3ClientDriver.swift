internal import Contracts
internal import HTTP3
internal import HTTPCore
internal import HTTPTransport
internal import Synchronization

//
//  HTTP3ClientDriver.swift
//  HTTPClient
//
//  Multiplexed async HTTP/3 client connection driver (RFC 9114) over any ``QUICConnection``
//  backbone (Apple `Network.framework`, portable Linux QUIC, or in-memory test fakes).
//  Opens the client's control / QPACK unidirectional streams at startup, pumps peer unidirectional
//  streams (SETTINGS, GOAWAY) in the background, and allocates one QUIC bidirectional stream per
//  concurrent HTTP request with zero head-of-line blocking between streams.
//

/// A multiplexed, concurrently shared HTTP/3 connection over a ``QUICConnection``.
actor HTTP3ClientDriver: MultiplexedClientDriver {
    typealias StreamID = QUICStreamID

    private struct StreamState {
        let quicStream: any QUICStream
        var headContinuation: CheckedContinuation<MultiplexedStreamHead, any Error>?
        var channel: PullChunkChannel
        var receivedHead: MultiplexedStreamHead?
        var finished = false
    }

    let origin: HTTPOrigin
    private let quic: any QUICConnection
    private var engine: HTTP3ClientConnection
    private var roleStreams: [HTTP3StreamRole: any QUICStream] = [:]
    private var streams: [QUICStreamID: StreamState] = [:]
    private var inboundTask: Task<Void, Never>?
    private var isClosed = false
    /// Whether ``close()`` has already torn down ``inboundTask`` and the underlying QUIC session.
    private var tornDown = false
    private let fastCanOpen = Atomic<Bool>(true)
    private let fastActiveCount = Atomic<Int>(0)

    nonisolated var canOpenStreamFast: Bool { fastCanOpen.load(ordering: .relaxed) }
    nonisolated var hasActiveStreamsFast: Bool { fastActiveCount.load(ordering: .relaxed) > 0 }
    nonisolated var httpVersion: HTTPClientProtocol { .http3 }
    /// QUIC always carries TLS 1.3 (RFC 9001 §4.2).
    nonisolated var tlsVersion: HTTPClientTLSVersion? { .tls13 }

    private func syncFastFlags() {
        fastCanOpen.store(
            canOpenMultiplexedStream(isClosed: isClosed, engineCanOpen: engine.canOpenStream),
            ordering: .relaxed
        )
        fastActiveCount.store(streams.count, ordering: .relaxed)
    }

    private var terminalError: any Error = HTTPClientError.connectionClosed

    init(origin: HTTPOrigin, quic: any QUICConnection, limits: HTTPLimits) {
        self.origin = origin
        self.quic = quic
        self.engine = HTTP3ClientConnection(limits: limits)
    }

    /// Opens the client's control and QPACK unidirectional streams, transmits initial `SETTINGS`,
    /// and starts listening for server-initiated unidirectional streams.
    func start() async throws {
        try await drainActions()
        let incoming = quic.inboundStreams()
        // Each peer stream is pumped as a child of the inbound task, so `close()` cancelling that task
        // also ends the pumps. A pump holds the driver, and a peer control stream stays open for the
        // whole connection: an unstructured pump outlived `close()` and kept the driver alive until
        // the transport ended the stream.
        inboundTask = Task { [weak self] in
            await withDiscardingTaskGroup { group in
                for await stream in incoming {
                    guard let self else {
                        return
                    }
                    group.addTask { await self.pumpInboundUniStream(stream) }
                }
                await self?.handleTransportClosed()
            }
        }
    }

    /// Whether this HTTP/3 connection can open another request stream.
    var canOpenStream: Bool {
        canOpenMultiplexedStream(isClosed: isClosed, engineCanOpen: engine.canOpenStream)
    }

    /// Number of currently active request streams.
    var activeStreams: Int {
        streams.count
    }

    /// Opens a QUIC bidirectional stream, sends the HTTP/3 request + body, and waits for response headers.
    func startStream(
        request: HTTPRequest,
        body: HTTPClientBody
    ) async throws -> (
        streamID: QUICStreamID, head: MultiplexedStreamHead, channel: PullChunkChannel
    ) {
        guard !isClosed, engine.canOpenStream else {
            throw HTTPClientError.connectionClosed
        }
        let quicStream = try await performTransport {
            try await quic.openStream(direction: .bidirectional)
        }
        let streamID = quicStream.id
        let channel = PullChunkChannel()
        streams[streamID] = StreamState(
            quicStream: quicStream,
            headContinuation: nil,
            channel: channel
        )
        syncFastFlags()

        switch body {
            case .empty:
                try engine.sendRequest(
                    streamID: streamID, request: request, body: [], endStream: true
                )
            case .bytes(let bytes):
                try engine.sendRequest(
                    streamID: streamID, request: request, body: bytes, endStream: true
                )
            case .stream:
                try engine.sendRequest(
                    streamID: streamID, request: request, body: [], endStream: false
                )
        }
        try await performTransport {
            try await drainActions()
        }

        // Pump this stream's response bytes concurrently.
        Task { [weak self] in
            await self?.pumpRequestStream(quicStream)
        }

        // If body is streamed, push upload chunks concurrently.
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
        syncFastFlags()
        return (streamID, head, channel)
    }

    /// Cancels `streamID` with `H3_REQUEST_CANCELLED`.
    func cancelStream(_ streamID: QUICStreamID) async {
        guard let state = streams.removeValue(forKey: streamID) else {
            return
        }
        state.headContinuation?.resume(throwing: HTTPClientError.cancelled)
        state.channel.finish(throwing: HTTPClientError.cancelled)
        state.quicStream.reset(errorCode: HTTP3ErrorCode.h3RequestCancelled.rawValue)
        engine.cancelStream(streamID)
        syncFastFlags()
        _ = try? await performTransport {
            try await drainActions()
        }
    }

    /// Sends graceful `GOAWAY` and closes the QUIC connection (`H3_NO_ERROR`).
    func close() async {
        guard !tornDown else {
            return
        }
        tornDown = true
        let wasAlreadyClosed = isClosed
        isClosed = true
        syncFastFlags()
        let inbound = inboundTask
        inboundTask = nil
        inbound?.cancel()
        if !wasAlreadyClosed {
            engine.beginShutdown()
            try? await drainActions()
            failAllStreams(with: HTTPClientError.connectionClosed)
        }
        await quic.close(errorCode: HTTP3ErrorCode.h3NoError.rawValue)
        await inbound?.value
    }

    // MARK: - Private I/O

    private func sendStreamData(
        streamID: QUICStreamID, bytes: [UInt8], endStream: Bool
    ) async throws {
        guard !isClosed, streams[streamID] != nil else { throw HTTPClientError.connectionClosed }
        try engine.sendData(streamID: streamID, bytes: bytes, endStream: endStream)
        try await performTransport {
            try await drainActions()
        }
    }

    private func drainActions() async throws {
        for action in engine.outbound() {
            switch action {
                case .openUniStream(let role, let preamble):
                    let stream = try await quic.openStream(direction: .unidirectional)
                    roleStreams[role] = stream
                    if !preamble.isEmpty {
                        try await stream.send(preamble, fin: false)
                    }
                case .send(let target, let bytes, let fin):
                    switch target {
                        case .role(let role):
                            if let stream = roleStreams[role] {
                                try await stream.send(bytes, fin: fin)
                            }
                        case .id(let sid):
                            if let state = streams[sid] {
                                try await state.quicStream.send(bytes, fin: fin)
                            }
                    }
                case .resetStream(let sid, let code):
                    streams[sid]?.quicStream.reset(errorCode: code)
                case .closeConnection(let code):
                    await quic.close(errorCode: code)
            }
        }
    }

    private func pumpInboundUniStream(_ stream: any QUICStream) async {
        let sid = stream.id
        while !isClosed, !Task.isCancelled {
            do {
                guard let (bytes, fin) = try await stream.receive() else {
                    return
                }
                let events = try engine.receive(streamID: sid, bytes: bytes, fin: fin)
                handleEvents(events)
                if fin {
                    return
                }
            }
            catch {
                let mapped = Self.mapTransportError(error)
                handleTransportFailure(mapped)
                await quic.close(errorCode: HTTP3ErrorCode.h3GeneralProtocolError.rawValue)
                return
            }
        }
    }

    private func pumpRequestStream(_ stream: any QUICStream) async {
        let sid = stream.id
        while !isClosed, !Task.isCancelled {
            do {
                guard let (bytes, fin) = try await stream.receive() else {
                    if let state = streams.removeValue(forKey: sid) {
                        syncFastFlags()
                        state.headContinuation?.resume(throwing: HTTPClientError.connectionClosed)
                        state.channel.finish()
                    }
                    return
                }
                let events = try engine.receive(streamID: sid, bytes: bytes, fin: fin)
                handleEvents(events)
                if fin {
                    return
                }
            }
            catch {
                let mapped = Self.mapTransportError(error)
                if let state = streams.removeValue(forKey: sid) {
                    syncFastFlags()
                    state.headContinuation?.resume(throwing: mapped)
                    state.channel.finish(throwing: mapped)
                }
                return
            }
        }
    }

    private func handleEvents(_ events: [HTTP3ClientConnection.Event]) {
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
                case .informational, .responseTrailers:
                    break
                case .responseData(let id, let chunk):
                    streams[id]?.channel.push(chunk)
                case .responseEnd(let id):
                    guard let state = streams.removeValue(forKey: id) else { continue }
                    state.headContinuation?
                        .resume(
                            throwing: HTTPClientError.malformedResponse(
                                "HTTP/3 stream ended before headers"
                            )
                        )
                    state.channel.finish()
                case .goAway(let lastID):
                    let unprocessed = streams.keys.filter { $0.rawValue >= lastID.rawValue }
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

    private func handleTransportClosed() {
        handleTransportFailure(HTTPClientError.connectionClosed)
    }

    private func performTransport<T>(_ work: () async throws -> T) async throws -> T {
        do {
            return try await work()
        }
        catch {
            let mapped = Self.mapTransportError(error)
            handleTransportFailure(mapped)
            throw mapped
        }
    }

    @Proof(.realizes, .tla("HTTP2DriverLifecycle!WriteFailureEvictsDriver"))
    @Proof(.realizes, .tla("HTTP2DriverLifecycle!NoLeakedStreamsOnClose"))
    private func handleTransportFailure(_ error: any Error) {
        isClosed = true
        syncFastFlags()
        inboundTask?.cancel()
        failAllStreams(with: error)
    }

    private static func mapTransportError(_ error: any Error) -> any Error {
        if error is CancellationError || error is HTTPClientError {
            return error
        }
        if error is HTTP3Error {
            return HTTPClientError.malformedResponse("HTTP/3 protocol error: \(error)")
        }
        return HTTPClientError.connectionClosed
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
