import HTTPTestSupport
import Synchronization
import Testing

@testable import HTTPQUIC

/// RFC 9000 §8.2.2: an endpoint echoes each PATH_CHALLENGE in a PATH_RESPONSE.
///
/// All the challenges of one packet are answered in one packet, so a peer cannot make it send a
/// packet per frame.
@Suite("PATH_CHALLENGE is answered")
struct PortableQUICPathChallengeTests {
    @Test("Every challenge of a packet is echoed, all in one packet")
    func challengesAreEchoedInOnePacket() async throws {
        let server = OneRTTServer.make()
        let challenges: [[UInt8]] = (1 ... 3).map { Array(repeating: UInt8($0), count: 8) }
        try await server.receive(challenges.map(QUICFrame.pathChallenge), number: 0)
        let responses = server.sent.list.withLock(\.self)
            .map { datagram in
                server.frames(of: datagram)
                    .compactMap { frame -> [UInt8]? in
                        guard case .pathResponse(let data) = frame else {
                            return nil
                        }
                        return data
                    }
            }
            .filter { !$0.isEmpty }
        #expect(responses == [challenges])
    }
}
