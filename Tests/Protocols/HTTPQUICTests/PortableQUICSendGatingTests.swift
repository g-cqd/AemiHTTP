import Crypto
import HTTPCore
import HTTPTLS
import Synchronization
import Testing

@testable import HTTPQUIC

/// RFC 9000 §4.1 and RFC 9002 §7 on a live connection: what a server sends is bounded by the
/// client's flow-control credit and by the congestion window, and waits rather than being dropped.
@Suite("Portable QUIC server sends within flow-control credit and the congestion window")
struct PortableQUICSendGatingTests {
    @Test("A response larger than the client's stream credit waits for MAX_STREAM_DATA")
    func streamCreditBoundsTheResponse() async throws {
        let server = OneRTTServer.make(peerStreamCredit: 1_500)
        try await server.connection.processFrames(
            [.stream(id: 0, offset: 0, fin: true, data: Array("GET".utf8))],
            space: .application
        )
        let stream = try #require(
            server.connection.core.withLock { $0.transport.streamBoxes[QUICStreamID(0)] })
        try await stream.send(Array(repeating: 0x52, count: 10_000), fin: true)
        #expect(server.streamOctets(on: 0) == 1_500)
        try await server.connection.processFrames(
            [.maxStreamData(streamID: 0, maximum: 10_000)],
            space: .application
        )
        #expect(server.streamOctets(on: 0) == 10_000)
    }

    @Test("What leaves at once is bounded by the congestion window")
    func congestionWindowBoundsTheBurst() async throws {
        let server = OneRTTServer.make(peerStreamCredit: 1 << 24)
        try await server.connection.processFrames(
            [.stream(id: 0, offset: 0, fin: true, data: Array("GET".utf8))],
            space: .application
        )
        let window = server.connection.core.withLock(\.transport.recovery.congestionWindow)
        let stream = try #require(
            server.connection.core.withLock { $0.transport.streamBoxes[QUICStreamID(0)] })
        try await stream.send(Array(repeating: 0x52, count: 4 * window), fin: true)
        let sent = server.streamOctets(on: 0)
        #expect(sent > 0)
        #expect(sent <= window, "sent \(sent) with a \(window)-byte window and no ACK")
    }
}
