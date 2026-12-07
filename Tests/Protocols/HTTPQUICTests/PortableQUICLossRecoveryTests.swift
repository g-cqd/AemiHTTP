import HTTPCore
import HTTPTestSupport
import Synchronization
import Testing

@testable import HTTPQUIC

/// RFC 9002 §6.2 on a live connection: data the peer never acknowledges is sent again by the probe
/// timeout, without any further packet from the peer.
@Suite("Portable QUIC connections resend unacknowledged data on the probe timeout")
struct PortableQUICLossRecoveryTests {
    private static func streamFrames(in datagram: [UInt8], server: OneRTTServer) -> [QUICFrame] {
        let packets = try? QUICPacketCodec.decodeDatagram(
            datagram,
            localCIDLength: OneRTTServer.clientCID.count,
            initialProtector: nil,
            handshakeProtector: nil,
            applicationProtector: server.serverKeys,
            largestReceived: [:]
        )
        guard case .shortHeader(_, _, let frames) = packets?.first else {
            return []
        }
        return frames.filter {
            if case .stream = $0 {
                true
            }
            else {
                false
            }
        }
    }

    @Test("A response whose packet is lost is sent again by the probe timeout")
    func lostResponseIsResent() async throws {
        let server = OneRTTServer.make()
        let request = QUICFrame.stream(id: 0, offset: 0, fin: true, data: Array("GET".utf8))
        try await server.connection.processFrames([request], space: .application)
        let stream = try #require(
            server.connection.core.withLock { $0.streamBoxes[QUICStreamID(0)] })
        try await stream.send(Array("response".utf8), fin: true)
        let sentAtFirst = server.sent.list.withLock(\.count)

        // No ACK ever arrives: the packet is lost. The probe timeout must resend its frames.
        for _ in 0 ..< TestLivenessBudget.pollCount
        where server.sent.list.withLock(\.count) == sentAtFirst {
            try await Task.sleep(for: TestLivenessBudget.pollInterval)
        }
        let datagrams = server.sent.list.withLock(\.self)
        try #require(datagrams.count > sentAtFirst, "nothing was resent")
        let resent = datagrams[sentAtFirst...].flatMap { Self.streamFrames(in: $0, server: server) }
        #expect(resent.contains(.stream(id: 0, offset: 0, fin: true, data: Array("response".utf8))))
    }
}
