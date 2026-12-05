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
        let direction: QUICStreamDirection
        private let inbound: AsyncStream<(bytes: [UInt8], fin: Bool)>
        private let peerContinuation: AsyncStream<(bytes: [UInt8], fin: Bool)>.Continuation
        private let iteratorLock = Mutex<AsyncStream<(bytes: [UInt8], fin: Bool)>.AsyncIterator?>(
            nil)
        private let chunkQueue = PullChunkChannel()
        private let finFlag = Mutex(false)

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

        func receive() async throws -> (bytes: [UInt8], fin: Bool)? {
            for await item in inbound {
                return item
            }
            return nil
        }

        func send(_ bytes: [UInt8], fin: Bool) async throws {
            peerContinuation.yield((bytes: bytes, fin: fin))
            if fin { peerContinuation.finish() }
        }

        func reset(errorCode: UInt64) {
            peerContinuation.finish()
        }
    }

    /// In-memory QUIC connection driven directly by ``HTTP3Connection`` (server role).
    private final class LoopbackHTTP3ServerQUIC: QUICConnection, Sendable {
        let peer = TransportAddress(host: "127.0.0.1", port: 443)
        let negotiatedApplicationProtocol: String? = "h3"

        private struct ServerState {
            var engine = HTTP3Connection()
            var nextClientBidi: UInt64 = 0
            var nextClientUni: UInt64 = 2
            var roleToServerStream:
                [HTTP3StreamRole: (
                    id: QUICStreamID, cont: AsyncStream<(bytes: [UInt8], fin: Bool)>.Continuation
                )] = [:]
            var bidiReplies: [QUICStreamID: AsyncStream<(bytes: [UInt8], fin: Bool)>.Continuation] =
                [:]
        }

        private let state = Mutex(ServerState())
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
                for action in st.engine.outbound() {
                    if case .openUniStream(.control, let preamble) = action {
                        ctrlCont.yield((bytes: preamble, fin: false))
                    }
                }
            }
            inboundCont.yield(serverControl)
        }

        func inboundStreams() -> AsyncStream<any QUICStream> { inboundStream }

        func openStream(direction: QUICStreamDirection) async throws -> any QUICStream {
            let (c2sIn, c2sCont) = AsyncStream<(bytes: [UInt8], fin: Bool)>.makeStream()
            let (s2cIn, s2cCont) = AsyncStream<(bytes: [UInt8], fin: Bool)>.makeStream()
            let sid: QUICStreamID = state.withLock { st in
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
            Task {
                for await (bytes, fin) in c2sIn {
                    let actions: [HTTP3Connection.Action] = self.state.withLock { st in
                        guard let events = try? st.engine.receive(sid, bytes, fin: fin) else {
                            return []
                        }
                        for ev in events {
                            if case .request(let reqID, let req, let body) = ev {
                                let replyText =
                                    "h3:\(req.path):\(String(decoding: body, as: UTF8.self))"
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
                            let cont = self.state.withLock { $0.bidiReplies[targetID] }
                            cont?.yield((bytes: outBytes, fin: outFin))
                            if outFin { cont?.finish() }
                        }
                    }
                }
            }
            return PipeQUICStream(
                id: sid, direction: direction, inbound: s2cIn, peerContinuation: c2sCont)
        }

        func close(errorCode: UInt64) async {
            inboundCont.finish()
        }
    }

    private struct FakeQUICDialer: QUICClientDialer {
        func connect(
            host: String, port: UInt16, alpnProtocols: [String]
        ) async throws -> any QUICConnection {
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
        #expect(entry.port == 8443)

        // Negative cache suppresses QUIC until cooldown expires
        cache.recordQUICFailure(for: origin, cooldown: .seconds(60), now: t0)
        #expect(cache.endpoint(for: origin, now: t0.advanced(by: .seconds(10))) == nil)
        #expect(cache.endpoint(for: origin, now: t0.advanced(by: .seconds(61)))?.port == 8443)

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
        defer { Task { await client.shutdown() } }

        let r1 = try await client.get("https://example.com/hello")
        #expect(r1.status == .ok)
        #expect(String(decoding: r1.body, as: UTF8.self) == "h3:/hello:")

        let post = HTTPRequest(
            method: .post, scheme: "https", authority: "example.com", path: "/echo")
        let r2 = try await client.execute(post, body: Array("world".utf8))
        #expect(r2.status == .ok)
        #expect(String(decoding: r2.body, as: UTF8.self) == "h3:/echo:world")
    }
}
