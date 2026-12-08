import Crypto
import HTTPCore
import HTTPTLS
import HTTPTransport
import Synchronization
import Testing

@testable import HTTPQUIC

/// Drives the portable server connection's frame handling directly, as a hostile or merely busy peer
/// would, without a handshake: the limits under test sit after packet protection.
@Suite("Portable QUIC server enforces and re-grants stream and flow-control credit (RFC 9000 §4)")
struct PortableQUICServerCreditTests {
    private static let limits = PortableQUICServerConnection.localLimits

    private static func makeConnection() -> PortableQUICServerConnection {
        let connection = PortableQUICServerConnection(
            peer: TransportAddress(host: "127.0.0.1", port: 4_433),
            clientOriginalDCID: Array(repeating: 0x11, count: 8),
            peerConnectionID: Array(repeating: 0x22, count: 8),
            identitySelector: NoHandshake(),
            alpnProtocols: ["h3"]
        ) { _ in
            // Packets leave nowhere; the tests read the connection's state.
        }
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

    private static func request(_ index: UInt64, bytes: Int = 1, fin: Bool = true) -> QUICFrame {
        .stream(id: index << 2, offset: 0, fin: fin, data: Array(repeating: 0x41, count: bytes))
    }

    @Test("Opening a request stream past the advertised count closes with STREAM_LIMIT_ERROR")
    func streamCountIsEnforced() async throws {
        let connection = Self.makeConnection()
        let first = Self.limits.initialMaxStreamsBidi
        await #expect(throws: QUICProtocolError.transport(.streamLimit, "stream limit exceeded")) {
            try await connection.processFrames([Self.request(first)], space: .application)
        }
        #expect(connection.inspect(\.closed))
    }

    @Test("A stream sending past its window closes with FLOW_CONTROL_ERROR")
    func streamWindowIsEnforced() async throws {
        let connection = Self.makeConnection()
        let window = Int(Self.limits.initialMaxStreamDataBidiRemote)
        try await connection.processFrames(
            [Self.request(0, bytes: window, fin: false)],
            space: .application
        )
        await #expect(
            throws: QUICProtocolError.transport(.flowControl, "flow-control limit exceeded")
        ) {
            try await connection.processFrames(
                [.stream(id: 0, offset: UInt64(window), fin: false, data: [0x41])],
                space: .application
            )
        }
    }

    @Test("Streams together sending past the connection window close with FLOW_CONTROL_ERROR")
    func connectionWindowIsEnforced() async throws {
        let connection = Self.makeConnection()
        let perStream = Int(Self.limits.initialMaxStreamDataBidiRemote)
        let fitting = Self.limits.initialMaxData / UInt64(perStream)
        for index in 0 ..< fitting {
            try await connection.processFrames(
                [Self.request(index, bytes: perStream, fin: false)],
                space: .application
            )
        }
        await #expect(throws: QUICProtocolError.self) {
            try await connection.processFrames(
                [Self.request(fitting, bytes: 1, fin: false)],
                space: .application
            )
        }
    }

    @Test(
        "Data on a server send-only stream, or a stream the server never opened, is STREAM_STATE_ERROR"
    )
    func streamDirectionIsEnforced() async throws {
        let unidirectional = Self.makeConnection()
        await #expect(
            throws: QUICProtocolError.transport(.streamState, "peer sent on a send-only stream")
        ) {
            try await unidirectional.processFrames(
                [.stream(id: 3, offset: 0, fin: false, data: [1])],
                space: .application
            )
        }
        let unopened = Self.makeConnection()
        let notOpened = QUICProtocolError.transport(
            .streamState,
            "peer sent on a stream not yet opened"
        )
        await #expect(throws: notOpened) {
            try await unopened.processFrames(
                [.stream(id: 1, offset: 0, fin: false, data: [1])],
                space: .application
            )
        }
    }

    @Test("Changing a stream's final size closes with FINAL_SIZE_ERROR")
    func finalSizeIsEnforced() async throws {
        let connection = Self.makeConnection()
        try await connection.processFrames(
            [.stream(id: 0, offset: 0, fin: true, data: [1, 2, 3])],
            space: .application
        )
        let keep = connection.core.withLock { $0.transport.streamBoxes[QUICStreamID(0)] }
        #expect(keep != nil)
        // The stream is done receiving; a late frame for it is ignored, never re-opened.
        try await connection.processFrames(
            [.stream(id: 0, offset: 0, fin: true, data: [1, 2, 3, 4])],
            space: .application
        )
        let other = Self.makeConnection()
        try await other.processFrames(
            [.stream(id: 0, offset: 4, fin: false, data: [5])],
            space: .application
        )
        let belowReceived = QUICProtocolError.transport(
            .finalSize,
            "final size below data already received"
        )
        await #expect(throws: belowReceived) {
            try await other.processFrames(
                [.stream(id: 0, offset: 0, fin: true, data: [1, 2])],
                space: .application
            )
        }
    }

    @Test("A request finished both ways is freed and its count re-granted with MAX_STREAMS")
    func finishedStreamsAreFreedAndRegranted() async throws {
        let connection = Self.makeConnection()
        let window = Self.limits.initialMaxStreamsBidi
        for index in 0 ..< window {
            try await connection.processFrames([Self.request(index)], space: .application)
            let stream = try #require(
                connection.core.withLock { $0.transport.streamBoxes[QUICStreamID(index << 2)] })
            try await stream.send(Array("ok".utf8), fin: true)
        }
        let state = connection.core.withLock { st in
            (
                st.transport.streamBoxes.count, st.transport.ledger.liveCount,
                st.transport.ledger.peerStreamLimit(bidirectional: true)
            )
        }
        #expect(state.0 == 0)
        #expect(state.1 == 0)
        #expect(state.2 == 2 * window)
        // A late retransmission for a freed stream must not open it again.
        try await connection.processFrames([Self.request(0)], space: .application)
        #expect(connection.inspect(\.transport.streamBoxes).isEmpty)
        try await connection.processFrames([Self.request(window)], space: .application)
        #expect(connection.inspect(\.transport.streamBoxes).count == 1)
    }

    @Test("Reordered stream openings keep every implicitly opened stream usable")
    func implicitlyOpenedStreamsStayUsable() async throws {
        let connection = Self.makeConnection()
        try await connection.processFrames([Self.request(2, fin: false)], space: .application)
        try await connection.processFrames([Self.request(0, fin: false)], space: .application)
        try await connection.processFrames([Self.request(1, fin: false)], space: .application)
        #expect(connection.inspect(\.transport.streamBoxes).count == 3)
    }

    @Test("Stream credit grows only as the application reads, so unread data applies backpressure")
    func creditFollowsConsumption() async throws {
        let connection = Self.makeConnection()
        let window = Int(Self.limits.initialMaxStreamDataBidiRemote)
        try await connection.processFrames(
            [Self.request(0, bytes: window, fin: false)],
            space: .application
        )
        let sid = QUICStreamID(0)
        #expect(
            connection.core.withLock { $0.transport.ledger.receiveCredit(of: sid)?.limit }
                == UInt64(window))
        let stream = try #require(connection.core.withLock { $0.transport.streamBoxes[sid] })
        let chunk = try #require(try await stream.receive())
        #expect(chunk.bytes.count == window)
        #expect(
            connection.core.withLock { $0.transport.ledger.receiveCredit(of: sid)?.limit }
                == UInt64(2 * window))
        let refill = Array(repeating: UInt8(1), count: window)
        let next = QUICFrame.stream(id: 0, offset: UInt64(window), fin: false, data: refill)
        try await connection.processFrames([next], space: .application)
    }

    @Test("A reset stream returns its unread bytes to the connection window")
    func resetReturnsConnectionCredit() async throws {
        let connection = Self.makeConnection()
        let window = Self.limits.initialMaxStreamDataBidiRemote
        try await connection.processFrames(
            [Self.request(0, bytes: Int(window), fin: false)],
            space: .application
        )
        try await connection.processFrames(
            [.resetStream(streamID: 0, errorCode: 0x10C, finalSize: window)],
            space: .application
        )
        let connectionCredit = connection.inspect(\.transport.ledger.connectionCredit)
        #expect(connectionCredit.consumed == window)
        await #expect(
            throws: QUICProtocolError.transport(.finalSize, "reset final size below data received")
        ) {
            let other = Self.makeConnection()
            let partial = Self.request(0, bytes: 10, fin: false)
            try await other.processFrames([partial], space: .application)
            try await other.processFrames(
                [.resetStream(streamID: 0, errorCode: 0, finalSize: 5)],
                space: .application
            )
        }
    }
}

extension PortableQUICServerConnection {
    /// Reads connection state; Swift Testing's macros cannot capture the non-copyable lock itself.
    func inspect<T: Sendable>(_ read: (inout CoreState) -> T) -> T {
        core.withLock { read(&$0) }
    }

    func inspect<T: Sendable>(_ path: KeyPath<CoreState, T>) -> T {
        core.withLock { $0[keyPath: path] }
    }
}
