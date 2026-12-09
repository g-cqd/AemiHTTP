import Crypto
import HTTPCore
import HTTPTLS
import HTTPTransport
import Synchronization
import Testing

@testable import HTTPQUIC

/// RFC 9000 §10.2 and RFC 9001 §4.8: which CONNECTION_CLOSE an error produces, and in which packet
/// number spaces it is sent.
@Suite("QUIC connection close: mandated codes, sent where the peer can read them")
struct QUICConnectionCloseTests {
    private static func code(_ frame: QUICFrame?) -> (isApplication: Bool, code: UInt64)? {
        guard case .connectionClose(let isApplication, let code, _, _) = frame else {
            return nil
        }
        return (isApplication, code)
    }

    @Test("Transport violations close with their RFC 9000 §20.1 code as a transport close")
    func transportCodes() throws {
        let close = try #require(
            Self.code(.closing(after: QUICProtocolError.transport(.streamLimit, "x")))
        )
        #expect(!close.isApplication)
        #expect(close.code == 0x04)
    }

    @Test("A malformed frame is FRAME_ENCODING_ERROR, a malformed packet PROTOCOL_VIOLATION")
    func malformedCodes() throws {
        let frame = try #require(Self.code(.closing(after: QUICProtocolError.malformedFrame("x"))))
        let packet = try #require(
            Self.code(.closing(after: QUICProtocolError.malformedPacket("x")))
        )
        #expect(frame.code == 0x07)
        #expect(packet.code == 0x0A)
    }

    @Test("A TLS failure is CRYPTO_ERROR 0x100 plus its alert (RFC 9001 §4.8)")
    func tlsAlertCodes() throws {
        let noALPN = try #require(
            Self.code(.closing(after: TLSHandshakeError.noApplicationProtocol))
        )
        #expect(!noALPN.isApplication)
        #expect(noALPN.code == 0x100 + 120)
        let missing = try #require(
            Self.code(.closing(after: TLSHandshakeError.missingExtension(.quicTransportParameters)))
        )
        #expect(missing.code == 0x100 + 109)
    }

    @Test("After the peer's CONNECTION_CLOSE nothing is sent: the endpoint drains (§10.2.2)")
    func peerCloseSendsNothing() {
        let peerClosed = QUICProtocolError.connectionClosed(errorCode: 0, reason: "")
        #expect(QUICFrame.closing(after: peerClosed) == nil)
    }

    @Test("Any other failure is a transport INTERNAL_ERROR, never an HTTP/3 application code")
    func otherErrors() {
        struct Unexpected: Error {}
        let close = Self.code(.closing(after: Unexpected()))
        #expect(close?.isApplication == false)
        #expect(close?.code == 0x01)
    }

    @Test("An application close is sent as APPLICATION_ERROR outside 1-RTT packets (§10.2.3)")
    func applicationCloseOutsideOneRTT() {
        let application = QUICFrame.applicationClose(0x0105)
        #expect(Self.code(application.sendable(in: .application))?.isApplication == true)
        let early = Self.code(application.sendable(in: .handshake))
        #expect(early?.isApplication == false)
        #expect(early?.code == 0x0C)
    }

    @Test("A violation before 1-RTT keys closes in an Initial packet the client can read")
    func handshakeTimeViolationIsSentInInitial() async throws {
        let sent = SentDatagrams()
        let clientDCID = Array(repeating: UInt8(0x11), count: 8)
        let connection = PortableQUICServerConnection(
            peer: TransportAddress(host: "127.0.0.1", port: 4_433),
            clientOriginalDCID: clientDCID,
            peerConnectionID: Array(repeating: 0x22, count: 8),
            identitySelector: NoHandshake(),
            alpnProtocols: ["h3"]
        ) { datagram in
            sent.record(datagram)
        }
        // A client Initial is enough to allow a close under the amplification limit.
        connection.core.withLock { $0.amplification.received(1_200) }
        await #expect(throws: QUICProtocolError.self) {
            try await connection.processFrames([.handshakeDone], space: .initial)
        }
        let first = sent.list.withLock(\.first)
        let datagram = try #require(first)
        let (_, serverKeys) = QUICPacketProtection.initialProtectors(
            destinationConnectionID: clientDCID
        )
        let packets = try QUICPacketCodec.decodeDatagram(
            datagram,
            localCIDLength: 8,
            initialProtector: serverKeys,
            handshakeProtector: nil,
            applicationProtector: nil,
            largestReceived: [:]
        )
        guard case .initial(_, _, _, _, let frames) = packets.first else {
            Issue.record("expected an Initial packet, got \(packets)")
            return
        }
        let close = frames.compactMap(Self.code).first
        #expect(close?.isApplication == false)
        #expect(close?.code == 0x0A)
    }
}
