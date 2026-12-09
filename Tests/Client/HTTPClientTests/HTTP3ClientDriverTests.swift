import HTTP3
import HTTPCore
import HTTPTransport
import Synchronization
import Testing

@testable import HTTPClient

@Suite("HTTPClient — HTTP/3 Driver, Alt-Svc & QUIC Fallback")
struct HTTP3ClientDriverTests {
    /// Bidirectional in-memory QUIC stream pair connecting client and server ends.
    private final class PipeQUICStream: QUICStream, Sendable {
        let id: QUICStreamID

        deinit {
            // Test helper stream.
        }

        let direction: QUICStreamDirection

        private let inbound: AsyncStream<(bytes: [UInt8], fin: Bool)>
        private let peerContinuation: AsyncStream<(bytes: [UInt8], fin: Bool)>.Continuation

        init(
            id: QUICStreamID,
            direction: QUICStreamDirection,
            inbound: AsyncStream<(bytes: [UInt8], fin: Bool)>,
            peerContinuation: AsyncStream<(bytes: [UInt8], fin: Bool)>.Continuation
        ) {
            self.id = id
            self.direction = direction
            self.inbound = inbound
            self.peerContinuation = peerContinuation
        }

        func receive() async -> (bytes: [UInt8], fin: Bool)? {
            for await item in inbound {
                return item
            }
            return nil
        }

        func send(_ bytes: [UInt8], fin: Bool) async {
            peerContinuation.yield((bytes: bytes, fin: fin))
            if fin { peerContinuation.finish() }
        }

        func reset(errorCode _: UInt64) {
            peerContinuation.finish()
        }
    }

    /// In-memory QUIC connection driven directly by ``HTTP3Connection`` (server role).
    private struct LoopbackServerState {
        var engine = HTTP3Connection()
        var nextClientBidi: UInt64 = 0
        var nextClientUni: UInt64 = 2
        var roleToServerStream:
            [HTTP3StreamRole: (
                id: QUICStreamID, cont: AsyncStream<(bytes: [UInt8], fin: Bool)>.Continuation
            )] = [:]
        var bidiReplies: [QUICStreamID: AsyncStream<(bytes: [UInt8], fin: Bool)>.Continuation] =
            [:]
        /// Every stream continuation the fake holds, ended by `close(errorCode:)` as a real
        /// connection's close ends its streams.
        var open: [AsyncStream<(bytes: [UInt8], fin: Bool)>.Continuation] = []
    }

    private final class LoopbackHTTP3ServerQUIC: QUICConnection, Sendable {
        let peer = TransportAddress(host: "127.0.0.1", port: 443)

        deinit {
            // Test helper server.
        }

        let negotiatedApplicationProtocol: String? = "h3"

        private let state = Mutex(LoopbackServerState())
        private let inboundStream: AsyncStream<any QUICStream>
        private let inboundCont: AsyncStream<any QUICStream>.Continuation

        init() {
            let (s, c) = AsyncStream<any QUICStream>.makeStream()
            self.inboundStream = s
            self.inboundCont = c
            // Create server's control uni stream (id 3) and feed initial SETTINGS immediately
            let (ctrlIn, ctrlCont) = AsyncStream<(bytes: [UInt8], fin: Bool)>.makeStream()
            let (_, dummyCont) = AsyncStream<(bytes: [UInt8], fin: Bool)>.makeStream()
            let serverControl = PipeQUICStream(
                id: QUICStreamID(3),
                direction: .unidirectional,
                inbound: ctrlIn,
                peerContinuation: dummyCont
            )
            state.withLock { st in
                st.roleToServerStream[.control] = (QUICStreamID(3), ctrlCont)
                st.open += [ctrlCont, dummyCont]
                for action in st.engine.outbound() {
                    if case .openUniStream(.control, let preamble) = action {
                        ctrlCont.yield((bytes: preamble, fin: false))
                    }
                }
            }
            inboundCont.yield(serverControl)
        }

        func inboundStreams() -> AsyncStream<any QUICStream> { inboundStream }

        func openStream(direction: QUICStreamDirection) async -> any QUICStream {
            let (c2sIn, c2sCont) = AsyncStream<(bytes: [UInt8], fin: Bool)>.makeStream()
            let (s2cIn, s2cCont) = AsyncStream<(bytes: [UInt8], fin: Bool)>.makeStream()
            let sid: QUICStreamID = state.withLock { st in
                st.open += [c2sCont, s2cCont]
                guard direction == .bidirectional else {
                    let id = QUICStreamID(st.nextClientUni)
                    st.nextClientUni += 4
                    return id
                }
                let id = QUICStreamID(st.nextClientBidi)
                st.nextClientBidi += 4
                st.bidiReplies[id] = s2cCont
                return id
            }
            // Background pump delivering client bytes into server HTTP3Connection and pushing replies back
            Task { [weak self] in
                for await (bytes, fin) in c2sIn {
                    guard let self else {
                        return
                    }
                    let actions: [HTTP3Connection.Action] = state.withLock { st in
                        guard let events = try? st.engine.receive(sid, bytes, fin: fin) else {
                            return []
                        }
                        for ev in events {
                            if case .request(let reqID, let req, let body) = ev {
                                let replyText =
                                    "h3:\(req.path):\(String(decoding: body, as: Unicode.UTF8.self))"
                                try? st.engine.respond(
                                    to: reqID,
                                    HTTPResponse(status: .ok),
                                    body: Array(replyText.utf8)
                                )
                            }
                        }
                        return st.engine.outbound()
                    }
                    for action in actions {
                        if case .send(.id(let targetID), let outBytes, let outFin) = action {
                            let cont = state.withLock { $0.bidiReplies[targetID] }
                            cont?.yield((bytes: outBytes, fin: outFin))
                            if outFin { cont?.finish() }
                        }
                    }
                }
            }
            return PipeQUICStream(
                id: sid, direction: direction, inbound: s2cIn, peerContinuation: c2sCont
            )
        }

        func close(errorCode _: UInt64) async {
            inboundCont.finish()
            for stream in state.withLock(\.open) {
                stream.finish()
            }
        }
    }

    private struct FakeQUICDialer: QUICClientDialer {
        func connect(
            host _: String, port _: UInt16, alpnProtocols _: [String]
        ) async -> any QUICConnection {
            LoopbackHTTP3ServerQUIC()
        }
    }

    @Test("AltSvcCache parses h3 authority, max-age, clear, and negative UDP cooldown")
    func altSvcCacheParsing() throws {
        var cache = AltSvcCache()
        let origin = try HTTPOrigin(scheme: "https", authority: "example.com:443")
        let t0 = ContinuousClock.now
        cache.observe(headerValue: #"h3=":8443"; ma=600, h3-29=":443""#, for: origin, now: t0)
        let found = cache.endpoint(for: origin, now: t0)
        let entry = try #require(found)
        #expect(entry.host == "example.com")
        #expect(entry.port == 8_443)

        // Negative cache suppresses QUIC until cooldown expires
        cache.recordQUICFailure(for: origin, cooldown: .seconds(60), now: t0)
        #expect(cache.endpoint(for: origin, now: t0.advanced(by: .seconds(10))) == nil)
        #expect(cache.endpoint(for: origin, now: t0.advanced(by: .seconds(61)))?.port == 8_443)

        // `clear` removes entry
        cache.observe(headerValue: "clear", for: origin, now: t0)
        #expect(cache.endpoint(for: origin, now: t0) == nil)
    }

    @Test("HTTPClient executes concurrent multiplexed GET & POST over HTTP/3 via QUICClientDialer")
    func http3ClientEndToEndMultiplexing() async throws {
        var config = HTTPClientConfiguration()
        config.preferredProtocols = [.http3]
        config.quicDialer = FakeQUICDialer()
        let client = HTTPClient(configuration: config)
        // Shut down before returning, so the connection and its stream pumps are gone before the test ends.
        do {
            let r1 = try await client.get("https://example.com/hello")
            #expect(r1.status == .ok)
            #expect(r1.httpVersion == .http3 && r1.tlsVersion == .tls13)
            #expect(String(decoding: r1.body, as: Unicode.UTF8.self) == "h3:/hello:")

            let post = HTTPRequest(
                method: .post, scheme: "https", authority: "example.com", path: "/echo"
            )
            let r2 = try await client.execute(post, body: Array("world".utf8))
            #expect(r2.status == .ok)
            #expect(String(decoding: r2.body, as: Unicode.UTF8.self) == "h3:/echo:world")
        }
        catch {
            await client.shutdown()
            throw error
        }
        await client.shutdown()
    }

    /// A peer control stream: it delivers nothing and never ends, unless the task reading it is cancelled.
    private final class OpenControlStream: QUICStream, Sendable {
        let id = QUICStreamID(3)
        let direction = QUICStreamDirection.unidirectional

        deinit {
            // Nothing to release.
        }

        func receive() async -> (bytes: [UInt8], fin: Bool)? {
            try? await Task.sleep(for: .seconds(3_600))
            return nil
        }

        func send(_: [UInt8], fin _: Bool) async {
            // The client's writes to the peer are not read in this test.
        }

        func reset(errorCode _: UInt64) {
            // Nothing to tear down: the stream only ends when its reader is cancelled.
        }
    }

    /// A peer that opens its control stream and keeps it open, accepting whatever the client sends.
    private final class SilentPeerQUIC: QUICConnection, Sendable {
        let peer = TransportAddress(host: "127.0.0.1", port: 443)
        let negotiatedApplicationProtocol: String? = "h3"
        private let inbound: AsyncStream<any QUICStream>
        private let inboundCont: AsyncStream<any QUICStream>.Continuation

        init() {
            (inbound, inboundCont) = AsyncStream<any QUICStream>.makeStream()
            inboundCont.yield(OpenControlStream())
        }

        deinit {
            // Nothing to release.
        }

        func inboundStreams() -> AsyncStream<any QUICStream> { inbound }

        func openStream(direction: QUICStreamDirection) async -> any QUICStream {
            let (input, _) = AsyncStream<(bytes: [UInt8], fin: Bool)>.makeStream()
            let (_, sink) = AsyncStream<(bytes: [UInt8], fin: Bool)>.makeStream()
            return PipeQUICStream(
                id: QUICStreamID(2),
                direction: direction,
                inbound: input,
                peerContinuation: sink
            )
        }

        func close(errorCode _: UInt64) async {
            inboundCont.finish()
        }
    }

    @Test("a closed driver is released while the peer's control stream stays open")
    func closeReleasesDriverWithOpenControlStream() async throws {
        weak var released: HTTP3ClientDriver?
        do {
            let origin = try HTTPOrigin(scheme: "https", authority: "example.com:443")
            let driver = HTTP3ClientDriver(
                origin: origin,
                quic: SilentPeerQUIC(),
                limits: HTTPLimits()
            )
            released = driver
            try await driver.start()
            // Let the driver start pumping the peer's control stream before closing.
            try await Task.sleep(for: .milliseconds(50))
            await driver.close()
        }
        // Cancelled pumps return on their own tasks; give them a bounded moment.
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
        while released != nil, ContinuousClock.now < deadline {
            try await Task.sleep(for: .milliseconds(10))
        }
        #expect(
            released == nil, "a closed driver is not kept alive by its peer's open control stream")
    }

    private final class FailingStreamQUIC: QUICConnection, Sendable {
        let peer = TransportAddress(host: "127.0.0.1", port: 443)
        let negotiatedApplicationProtocol: String? = "h3"
        let failOnOpen: Bool
        private let inbound: AsyncStream<any QUICStream>
        private let inboundCont: AsyncStream<any QUICStream>.Continuation
        let closed = Mutex(false)

        init(failOnOpen: Bool) {
            self.failOnOpen = failOnOpen
            (inbound, inboundCont) = AsyncStream<any QUICStream>.makeStream()
        }

        deinit {
            // Test helper connection.
        }

        func inboundStreams() -> AsyncStream<any QUICStream> { inbound }

        func openStream(direction: QUICStreamDirection) async throws -> any QUICStream {
            if direction == .bidirectional, failOnOpen {
                throw TransportError.closed
            }
            return FailingQUICStream(
                id: QUICStreamID(direction == .bidirectional ? 0 : 2),
                direction: direction,
                failOnReceive: direction == .bidirectional && !failOnOpen
            )
        }

        func close(errorCode _: UInt64) async {
            closed.withLock { $0 = true }
            inboundCont.finish()
        }
    }

    private final class FailingQUICStream: QUICStream, Sendable {
        let id: QUICStreamID
        let direction: QUICStreamDirection
        let failOnReceive: Bool

        init(id: QUICStreamID, direction: QUICStreamDirection, failOnReceive: Bool) {
            self.id = id
            self.direction = direction
            self.failOnReceive = failOnReceive
        }

        deinit {
            // Test helper stream.
        }

        func receive() async throws -> (bytes: [UInt8], fin: Bool)? {
            if failOnReceive {
                throw TransportError.ioFailed("QUIC: ENOTCONN")
            }
            return nil
        }

        func send(_: [UInt8], fin _: Bool) async {
            // No-op test helper.
        }

        func reset(errorCode _: UInt64) {
            // No-op test helper.
        }
    }

    @Test(
        "transport error opening a QUIC request stream maps to connectionClosed and closes driver"
    )
    func openStreamTransportErrorClosesDriver() async throws {
        let origin = try HTTPOrigin(scheme: "https", authority: "example.com:443")
        let quic = FailingStreamQUIC(failOnOpen: true)
        let driver = HTTP3ClientDriver(
            origin: origin,
            quic: quic,
            limits: HTTPLimits()
        )
        try await driver.start()
        let request = HTTPRequest(
            method: .get,
            scheme: "https",
            authority: "example.com",
            path: "/"
        )
        await #expect(throws: HTTPClientError.connectionClosed) {
            _ = try await driver.startStream(request: request, body: .empty)
        }
        #expect(!driver.canOpenStreamFast)
        await driver.close()
        let quicClosed = quic.closed.withLock(\.self)
        #expect(
            quicClosed,
            "driver.close() must close QUIC and tear down inboundTask after a transport failure"
        )
    }

    @Test("transport error reading a QUIC request stream maps to connectionClosed")
    func receiveTransportErrorMapsToConnectionClosed() async throws {
        let origin = try HTTPOrigin(scheme: "https", authority: "example.com:443")
        let driver = HTTP3ClientDriver(
            origin: origin,
            quic: FailingStreamQUIC(failOnOpen: false),
            limits: HTTPLimits()
        )
        try await driver.start()
        let request = HTTPRequest(
            method: .get,
            scheme: "https",
            authority: "example.com",
            path: "/"
        )
        await #expect(throws: HTTPClientError.connectionClosed) {
            _ = try await driver.startStream(request: request, body: .empty)
        }
        await driver.close()
    }
}
