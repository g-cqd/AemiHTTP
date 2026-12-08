import Crypto
import HTTPCore
import HTTPQUIC
import HTTPTLS
import HTTPTransport
import Synchronization
import Testing

@testable import HTTPClient

#if canImport(Darwin)
    import Darwin
#elseif canImport(Glibc)
    import Glibc
#endif

/// Drives the portable client connection's frame handling directly, as a hostile server would,
/// without a handshake: the limits under test sit after packet protection.
@Suite("Portable QUIC client enforces and returns stream and flow-control credit (RFC 9000 §4)")
struct PortableQUICClientCreditTests {
    private static let limits = PortableQUICClientConnection.localLimits

    private static func makeConnection() throws -> PortableQUICClientConnection {
        let fd = try PortableQUICClientConnection.openConnectedUDPSocket(
            host: "127.0.0.1",
            port: 9
        )
        let connection = PortableQUICClientConnection(
            host: "127.0.0.1",
            port: 9,
            fd: fd,
            alpnProtocols: ["h3"],
            anchors: try TLSTrustAnchors(
                rootsDER: [try PortableQUICEndToEndTests.makeSelfSignedIdentity().certDER]
            )
        )
        let secret = SymmetricKey(size: .bits256)
        connection.core.withLock { st in
            st.applicationSend = QUICPacketProtection(
                suite: .aes128GcmSha256,
                trafficSecret: secret
            )
            st.handshakeComplete = true
            st.transport.handshakeConfirmed = true
            st.adoptPeerLimits(.permissivePeer(sourceConnectionID: [0x22]))
        }
        return connection
    }

    /// A server-opened unidirectional stream (control, QPACK) with index `index`.
    private static func serverUni(_ index: UInt64) -> UInt64 { (index << 2) | 0x3 }

    @Test("A server stream sending past the client's window closes with FLOW_CONTROL_ERROR")
    func streamWindowIsEnforced() async throws {
        let connection = try Self.makeConnection()
        let window = Int(Self.limits.initialMaxStreamDataUni)
        let flood = QUICFrame.stream(
            id: Self.serverUni(0),
            offset: 0,
            fin: false,
            data: Array(repeating: 0x41, count: window + 1)
        )
        let exceeded = QUICProtocolError.transport(.flowControl, "flow-control limit exceeded")
        await #expect(throws: exceeded) {
            try await connection.processFrames([flood], space: .application)
        }
        await connection.close(errorCode: 0)
    }

    @Test("A server opening more streams than the client allows closes with STREAM_LIMIT_ERROR")
    func streamCountIsEnforced() async throws {
        let connection = try Self.makeConnection()
        let beyond = QUICFrame.stream(
            id: Self.serverUni(Self.limits.initialMaxStreamsUni),
            offset: 0,
            fin: false,
            data: [0]
        )
        let exceeded = QUICProtocolError.transport(.streamLimit, "stream limit exceeded")
        await #expect(throws: exceeded) {
            try await connection.processFrames([beyond], space: .application)
        }
        await connection.close(errorCode: 0)
    }

    @Test("A server sending on a client send-only stream closes with STREAM_STATE_ERROR")
    func sendOnlyStreamsAreEnforced() async throws {
        let connection = try Self.makeConnection()
        let wrongWay = QUICFrame.stream(id: 2, offset: 0, fin: false, data: [0])
        let refused = QUICProtocolError.transport(.streamState, "peer sent on a send-only stream")
        await #expect(throws: refused) {
            try await connection.processFrames([wrongWay], space: .application)
        }
        await connection.close(errorCode: 0)
    }

    @Test("Credit is returned as the application reads, not as data arrives")
    func creditFollowsConsumption() async throws {
        let connection = try Self.makeConnection()
        let window = Int(Self.limits.initialMaxStreamDataUni)
        let sid = QUICStreamID(Self.serverUni(0))
        let full = QUICFrame.stream(
            id: sid.rawValue,
            offset: 0,
            fin: false,
            data: Array(repeating: 0x41, count: window)
        )
        try await connection.processFrames([full], space: .application)
        let before = connection.core.withLock { $0.transport.ledger.receiveCredit(of: sid)?.limit }
        #expect(before == UInt64(window))
        let stream = try #require(connection.core.withLock { $0.transport.streamBoxes[sid] })
        let chunk = try #require(try await stream.receive())
        #expect(chunk.bytes.count == window)
        let after = connection.core.withLock { $0.transport.ledger.receiveCredit(of: sid)?.limit }
        #expect(after == UInt64(2 * window))
        await connection.close(errorCode: 0)
    }

    @Test("A request stream finished both ways is forgotten")
    func finishedRequestStreamsAreFreed() async throws {
        let connection = try Self.makeConnection()
        let applied = connection.core.withLock { st in
            st.applyMaxStreams(bidirectional: true, maximum: 10)
        }
        #expect(applied.isEmpty)
        let request = await connection.openStream(direction: .bidirectional)
        try await request.send(Array("GET".utf8), fin: true)
        let response = QUICFrame.stream(id: 0, offset: 0, fin: true, data: Array("ok".utf8))
        try await connection.processFrames([response], space: .application)
        let tracked = connection.core.withLock {
            ($0.transport.streamBoxes.count, $0.transport.ledger.liveCount)
        }
        #expect(tracked.0 == 0)
        #expect(tracked.1 == 0)
        let delivered = try #require(try await request.receive())
        #expect(delivered.bytes == Array("ok".utf8))
        await connection.close(errorCode: 0)
    }

    @Test("A client refuses a STREAM frame in a Handshake packet with PROTOCOL_VIOLATION")
    func refusesStreamDataInHandshake() async throws {
        let connection = try Self.makeConnection()
        let injected = QUICFrame.stream(id: Self.serverUni(0), offset: 0, fin: false, data: [0])
        let refused = QUICProtocolError.transport(
            .protocolViolation,
            "frame not allowed in this packet type"
        )
        await #expect(throws: refused) {
            try await connection.processFrames([injected], space: .handshake)
        }
        await connection.close(errorCode: 0)
    }

    /// CWE-672: once closed, the connection must never send on its descriptor again.
    ///
    /// A QUIC packet was found inside an HTTP/1.1 response (2026-12-08): a timer or task still
    /// sending after close had written into the TCP socket that reused the number. The test owns
    /// the socket outright (one end of a pair, never released by the connection), so it observes
    /// a stray send without ever touching a number another test may hold.
    @Test("After close, no send reaches the connection's socket")
    func closedConnectionNeverSends() async throws {
        var pair: [Int32] = [-1, -1]
        // Glibc vends SOCK_DGRAM as the C enum `__socket_type`; `socketpair` takes Int32.
        #if canImport(Darwin)
            let datagram = SOCK_DGRAM
        #else
            let datagram = Int32(SOCK_DGRAM.rawValue)
        #endif
        try #require(socketpair(AF_UNIX, datagram, 0, &pair) == 0)
        let (socket, observer) = (pair[0], pair[1])
        defer {
            _ = PortableQUICClientConnection.closeDescriptor(socket)
            _ = PortableQUICClientConnection.closeDescriptor(observer)
        }
        let connection = PortableQUICClientConnection(
            host: "127.0.0.1",
            port: 9,
            fd: socket,
            alpnProtocols: ["h3"],
            anchors: try TLSTrustAnchors(
                rootsDER: [try PortableQUICEndToEndTests.makeSelfSignedIdentity().certDER]
            )
        ) { _ in
            // The test closes the pair itself, after the connection is done with it.
        }
        try connection.transmit([0x01])
        var probe = [UInt8](repeating: 0, count: 256)
        #expect(recv(observer, &probe, probe.count, Int32(MSG_DONTWAIT)) == 1, "the socket works")
        await connection.close(errorCode: 0)
        // Closing sends its CONNECTION_CLOSE before it seals the socket; that one is legitimate.
        while recv(observer, &probe, probe.count, Int32(MSG_DONTWAIT)) > 0 {
            // Drained.
        }
        #expect(throws: TransportError.closed) {
            try connection.transmit(Array(repeating: 0xCE, count: 64))
        }
        let stray = recv(observer, &probe, probe.count, Int32(MSG_DONTWAIT))
        #expect(stray <= 0, "a closed connection sent \(stray) octets on its socket")
    }

    /// Closing twice must not close the descriptor again: by then its number may belong to another
    /// socket, and closing that one breaks an unrelated connection (or traps libdispatch).
    @Test("A second close does not close the descriptor again")
    func closeIsIdempotent() async throws {
        let fd = try PortableQUICClientConnection.openConnectedUDPSocket(
            host: "127.0.0.1",
            port: 9
        )
        let closes = Mutex<[Int32]>([])
        let connection = PortableQUICClientConnection(
            host: "127.0.0.1",
            port: 9,
            fd: fd,
            alpnProtocols: ["h3"],
            anchors: try TLSTrustAnchors(
                rootsDER: [try PortableQUICEndToEndTests.makeSelfSignedIdentity().certDER]
            )
        ) { descriptor in
            closes.withLock { $0.append(descriptor) }
            _ = PortableQUICClientConnection.closeDescriptor(descriptor)
        }
        await connection.close(errorCode: 0)
        await connection.close(errorCode: 0)
        #expect(closes.withLock(\.self) == [fd])
    }
}
