import HTTPCore
import HTTPTransport
import Testing

@testable import HTTPClient

#if canImport(Network) && canImport(Security)
    import HTTPTestSupport
    import HTTPTLS
    @testable import HTTPTransport
#endif

@Suite("HTTPClient — Dead Multiplexed Driver Eviction & Recovery")
struct HTTP2DriverEvictionTests {
    private func makePostRequest() -> HTTPRequest {
        HTTPRequest(
            method: .post,
            scheme: "https",
            authority: "api.example.test",
            path: "/v1/messages",
            headerFields: HTTPFields()
        )
    }

    @Test(
        "HTTP/2 write failure in startStream closes driver, clears fastCanOpen, and evicts from pool"
    )
    func startStreamWriteFailureEvictsDriver() async throws {
        let transport = FaultyH2Transport(failSendAt: 2)
        let origin = try HTTPOrigin(scheme: "https", authority: "api.example.test")
        let connection = HTTPClientConnection(origin: origin, transport: transport)
        let driver = HTTP2ClientDriver(origin: origin, connection: connection, limits: .default)
        try await driver.start()
        #expect(driver.canOpenStreamFast)

        await #expect(throws: HTTPClientError.connectionClosed) {
            _ = try await driver.startStream(request: makePostRequest(), body: .bytes([1, 2, 3]))
        }

        #expect(!driver.canOpenStreamFast)
        #expect(!driver.hasActiveStreamsFast)
        #expect(await !driver.canOpenStream)
        #expect(await driver.activeStreams == 0)
        #expect(transport.isCancelled)
        #expect(transport.isClosed)

        let (chosen, live) = selectReadyDriverFast(from: [driver])
        #expect(chosen == nil)
        #expect(live.isEmpty)
    }

    @Test("HTTP/2 write failure fails concurrent in-flight stream immediately without hanging")
    func writeFailureFailsConcurrentInFlightStream() async throws {
        let transport = FaultyH2Transport(failSendAt: 3)
        let origin = try HTTPOrigin(scheme: "https", authority: "api.example.test")
        let connection = HTTPClientConnection(origin: origin, transport: transport)
        let driver = HTTP2ClientDriver(origin: origin, connection: connection, limits: .default)
        try await driver.start()

        let stream1Task = Task {
            try await driver.startStream(request: makePostRequest(), body: .empty)
        }
        while transport.sendCount < 2 {
            await Task.yield()
        }

        await #expect(throws: HTTPClientError.connectionClosed) {
            _ = try await driver.startStream(request: makePostRequest(), body: .empty)
        }
        await #expect(throws: HTTPClientError.connectionClosed) {
            _ = try await stream1Task.value
        }

        #expect(!driver.canOpenStreamFast)
        #expect(!driver.hasActiveStreamsFast)
        #expect(await driver.activeStreams == 0)
    }

    @Test(
        "Queued flushOutbound waiter does not write to closed transport after earlier write fails")
    func queuedFlushWaiterAbortsWithoutExtraWrite() async throws {
        let transport = FaultyH2Transport(blockSendAt: 2)
        let origin = try HTTPOrigin(scheme: "https", authority: "api.example.test")
        let connection = HTTPClientConnection(origin: origin, transport: transport)
        let driver = HTTP2ClientDriver(origin: origin, connection: connection, limits: .default)
        try await driver.start()

        let first = Task {
            try await driver.startStream(request: makePostRequest(), body: .bytes([1]))
        }
        await transport.waitUntilSendBlocked()

        let second = Task {
            try await driver.startStream(request: makePostRequest(), body: .bytes([2]))
        }
        for _ in 0 ..< 10 { await Task.yield() }

        transport.failBlockedSend(with: TransportError.ioFailed("Socket is not connected"))

        await #expect(throws: HTTPClientError.connectionClosed) {
            _ = try await first.value
        }
        await #expect(throws: HTTPClientError.connectionClosed) {
            _ = try await second.value
        }

        #expect(transport.sendCount == 2)
        #expect(!driver.canOpenStreamFast)
        #expect(await driver.activeStreams == 0)
    }

    @Test("Cancellation during flushOutbound propagates CancellationError and evicts driver")
    func cancellationDuringFlushOutboundEvictsDriver() async throws {
        let transport = FaultyH2Transport(failSendAt: 2, failWithCancellation: true)
        let origin = try HTTPOrigin(scheme: "https", authority: "api.example.test")
        let connection = HTTPClientConnection(origin: origin, transport: transport)
        let driver = HTTP2ClientDriver(origin: origin, connection: connection, limits: .default)
        try await driver.start()

        await #expect(throws: CancellationError.self) {
            _ = try await driver.startStream(request: makePostRequest(), body: .bytes([1, 2]))
        }

        #expect(!driver.canOpenStreamFast)
        #expect(!driver.hasActiveStreamsFast)
        #expect(await driver.activeStreams == 0)
        #expect(transport.isClosed)
    }

    @Test("Streamed upload write failure in sendStreamData evicts HTTP/2 and HTTP/3 drivers")
    func streamedUploadWriteFailureEvictsDrivers() async throws {
        let transport = FaultyH2Transport(failSendAt: 3)
        let origin = try HTTPOrigin(scheme: "https", authority: "api.example.test")
        let connection = HTTPClientConnection(origin: origin, transport: transport)
        let h2Driver = HTTP2ClientDriver(origin: origin, connection: connection, limits: .default)
        try await h2Driver.start()

        let (h2Stream, h2Cont) = AsyncThrowingStream<[UInt8], any Error>.makeStream()
        h2Cont.yield([1, 2, 3, 4])
        h2Cont.finish()

        await #expect(throws: HTTPClientError.connectionClosed) {
            _ = try await h2Driver.startStream(
                request: makePostRequest(),
                body: .stream(contentLength: 4, h2Stream)
            )
        }
        #expect(!h2Driver.canOpenStreamFast)
        #expect(await h2Driver.activeStreams == 0)
        #expect(transport.isClosed)

        let h3Driver = HTTP3ClientDriver(
            origin: origin, quic: FaultyH3QUICConnection(), limits: .default
        )
        try await h3Driver.start()
        let (h3Stream, h3Cont) = AsyncThrowingStream<[UInt8], any Error>.makeStream()
        h3Cont.yield([1, 2, 3, 4])
        h3Cont.finish()

        await #expect(throws: HTTPClientError.connectionClosed) {
            _ = try await h3Driver.startStream(
                request: makePostRequest(),
                body: .stream(contentLength: 4, h3Stream)
            )
        }
        #expect(!h3Driver.canOpenStreamFast)
        #expect(await h3Driver.activeStreams == 0)
        await h3Driver.close()
    }

    @Test("Contract helpers classify driver eligibility and pool disposition accurately")
    func contractHelpers() {
        #expect(canOpenMultiplexedStream(isClosed: false, engineCanOpen: true))
        #expect(!canOpenMultiplexedStream(isClosed: true, engineCanOpen: true))
        #expect(!canOpenMultiplexedStream(isClosed: false, engineCanOpen: false))
        #expect(!canOpenMultiplexedStream(isClosed: true, engineCanOpen: false))

        #expect(multiplexedDriverDisposition(canOpen: true, hasActive: false) == 2)
        #expect(multiplexedDriverDisposition(canOpen: true, hasActive: true) == 2)
        #expect(multiplexedDriverDisposition(canOpen: false, hasActive: true) == 1)
        #expect(multiplexedDriverDisposition(canOpen: false, hasActive: false) == 0)

        #if canImport(Network) && canImport(Security)
            #expect(NetworkFrameworkConnection.shouldCancelOnPostReadyState(isFailed: true))
            #expect(!NetworkFrameworkConnection.shouldCancelOnPostReadyState(isFailed: false))
        #endif
    }

    #if canImport(Network) && canImport(Security)
        private func seedDeadH2Driver(
            in client: HTTPClient,
            for origin: HTTPOrigin
        ) async throws -> (HTTP2ClientDriver, FaultyH2Transport) {
            let transport = FaultyH2Transport(failSendAt: 2)
            let conn = HTTPClientConnection(origin: origin, transport: transport)
            let driver = HTTP2ClientDriver(origin: origin, connection: conn, limits: .default)
            try await driver.start()
            client.pool.insertH2Driver(driver, for: origin)
            return (driver, transport)
        }

        private func runPoolRecoveryCheck(port: UInt16, certificate: [UInt8]) async throws {
            var configuration = HTTPClientConfiguration()
            configuration.tlsStack = .platform
            configuration.preferredProtocols = [.http2, .http1_1]
            configuration.trustAnchors = try TLSTrustAnchors(rootsDER: [certificate])
            let client = HTTPClient(configuration: configuration)
            let origin = try HTTPOrigin(scheme: "https", authority: "localhost:\(port)")

            let (deadDriver, deadTransport) = try await seedDeadH2Driver(in: client, for: origin)
            let post = HTTPRequest(
                method: .post,
                scheme: "https",
                authority: "localhost:\(port)",
                path: "/",
                headerFields: HTTPFields()
            )
            await #expect(throws: HTTPClientError.connectionClosed) {
                _ = try await client.withResponse(post, body: .bytes([0x7B, 0x7D])) { _ in
                    // Expect failure before response head.
                }
            }
            #expect(!deadDriver.canOpenStreamFast)
            #expect(deadTransport.isClosed)

            let postStatus: HTTPStatus = try await client.withResponse(
                post, body: .bytes([0x7B, 0x7D])
            ) { response in
                #expect(response.httpVersion == .http2)
                while try await response.next() != nil {
                    // Drain response chunks.
                }
                return response.status
            }
            #expect(postStatus == .ok)

            let (deadDriver2, deadTransport2) = try await seedDeadH2Driver(in: client, for: origin)
            let getResponse = try await client.get("https://localhost:\(port)/")
            #expect(getResponse.status == .ok)
            #expect(getResponse.httpVersion == .http2)
            #expect(!deadDriver2.canOpenStreamFast)
            #expect(deadTransport2.isClosed)

            await client.shutdown()
        }

        @Test(
            "Pooled HTTP/2 POST and GET recover on fresh connection after dead driver write failure"
        )
        func pooledHTTP2RecoversAfterDeadDriverWriteFailure() async throws {
            try await HTTPSTestServer.withServer { port, certificate in
                try await runPoolRecoveryCheck(port: port, certificate: certificate)
            }
        }
    #endif
}
