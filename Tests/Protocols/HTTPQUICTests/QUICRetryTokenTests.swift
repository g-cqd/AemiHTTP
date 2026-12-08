import HTTPTestSupport
import Testing

@testable import HTTPQUIC

/// RFC 9000 §8.1.2-§8.1.3 and RFC 9001 §5.8: Retry tokens bind a client's address and the
/// exchange's connection IDs, expire, and are useless to anyone but the listener that issued them.
@Suite("QUIC Retry tokens and packets")
struct QUICRetryTokenTests {
    static let address: [UInt8] = [0x10, 0x02, 0x1F, 0x90, 127, 0, 0, 1]
    static let contents = QUICRetryTokenSealer.Contents(
        originalDestinationConnectionID: Array(repeating: 0x11, count: 8),
        retrySourceConnectionID: Array(repeating: 0x22, count: 8)
    )

    @Test("A token opens, for the address it was issued to, to what it sealed")
    func roundTrip() throws {
        let sealer = QUICRetryTokenSealer()
        let token = try #require(sealer.seal(Self.contents, for: Self.address))
        #expect(sealer.open(token, from: Self.address) == .valid(Self.contents))
    }

    @Test("A token from another address, altered, or sealed by another listener is not recognized")
    func foreignTokens() throws {
        let sealer = QUICRetryTokenSealer()
        let token = try #require(sealer.seal(Self.contents, for: Self.address))
        var otherAddress = Self.address
        otherAddress[7] = 2
        #expect(sealer.open(token, from: otherAddress) == .unrecognized)
        for index in [0, token.count / 2, token.count - 1] {
            var altered = token
            altered[index] ^= 0x01
            #expect(sealer.open(altered, from: Self.address) == .unrecognized)
        }
        #expect(QUICRetryTokenSealer().open(token, from: Self.address) == .unrecognized)
        #expect(sealer.open([], from: Self.address) == .unrecognized)
    }

    @Test("A token expires after its lifetime")
    func expiry() throws {
        let start = ContinuousClock.now
        let sealer = QUICRetryTokenSealer(lifetime: .seconds(10), now: start)
        let token = try #require(sealer.seal(Self.contents, for: Self.address, at: start))
        let fresh = sealer.open(token, from: Self.address, at: start + .seconds(10))
        #expect(fresh == .valid(Self.contents))
        let stale = sealer.open(token, from: Self.address, at: start + .seconds(11))
        #expect(stale == .expired)
    }

    @Test("A Retry carries its token and an integrity tag bound to the original Destination ID")
    func retryPacket() throws {
        let original = Self.contents.originalDestinationConnectionID
        let clientID = Array(repeating: UInt8(0x33), count: 4)
        let token = Array(repeating: UInt8(0x44), count: 40)
        let retry = try QUICPacketCodec.encodeRetry(
            dcid: clientID,
            scid: Self.contents.retrySourceConnectionID,
            token: token,
            originalDestinationConnectionID: original
        )
        #expect(
            QUICPacketProtection.verifyRetryPacket(retry, originalDestinationConnectionID: original)
        )
        #expect(
            !QUICPacketProtection.verifyRetryPacket(
                retry,
                originalDestinationConnectionID: Self.contents.retrySourceConnectionID
            )
        )
        let decoded = try QUICPacketCodec.decodeDatagram(
            retry,
            localCIDLength: clientID.count,
            initialProtector: nil,
            handshakeProtector: nil,
            applicationProtector: nil,
            largestReceived: [:]
        )
        guard case .retry(let dcid, let scid, let carried, _) = decoded.first else {
            Issue.record("expected a Retry, decoded \(decoded)")
            return
        }
        #expect(dcid == clientID)
        #expect(scid == Self.contents.retrySourceConnectionID)
        #expect(carried == token)
    }
}
