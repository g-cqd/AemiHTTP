import HTTPTestSupport
import Testing

@testable import HTTPQUIC

/// RFC 9000 §8.1.2-§8.1.3 at the listener: what a new Initial gets before any state is kept.
@Suite("A QUIC listener validates new clients' addresses")
struct QUICServerAddressValidationTests {
    static let client = QUICRetryTokenTests.address
    static let original = QUICRetryTokenTests.contents.originalDestinationConnectionID
    static let clientID = Array(repeating: UInt8(0x33), count: 4)

    /// A listener that is never started: address validation needs no socket and no identity.
    private static func listener(_ policy: QUICAddressValidation) -> PortableQUICServerTransport {
        PortableQUICServerTransport(identitySelector: NoHandshake(), addressValidation: policy)
    }

    private static func initial(to dcid: [UInt8], token: [UInt8] = []) -> QUICPacketCodec.NewInitial
    {
        QUICPacketCodec.NewInitial(
            destinationConnectionID: dcid,
            sourceConnectionID: clientID,
            token: token
        )
    }

    /// The Retry `check` answers with: its Source Connection ID and token.
    private static func retry(
        in check: PortableQUICServerTransport.AddressCheck
    ) -> (scid: [UInt8], token: [UInt8])? {
        guard case .reply(let datagram) = check,
            QUICPacketProtection.verifyRetryPacket(
                datagram,
                originalDestinationConnectionID: original
            ),
            case .retry(_, let scid, let token, _) =
                try? QUICPacketCodec.decodeDatagram(
                    datagram,
                    localCIDLength: clientID.count,
                    initialProtector: nil,
                    handshakeProtector: nil,
                    applicationProtector: nil,
                    largestReceived: [:]
                )
                .first
        else {
            return nil
        }
        return (scid, token)
    }

    /// Whether `check` closes the connection with INVALID_TOKEN, sealed for the Initial to `dcid`.
    private static func isInvalidToken(
        _ check: PortableQUICServerTransport.AddressCheck, dcid: [UInt8]
    ) -> Bool {
        guard case .reply(let datagram) = check else {
            return false
        }
        let keys = QUICPacketProtection.initialProtectors(destinationConnectionID: dcid)
        let packets = try? QUICPacketCodec.decodeDatagram(
            datagram,
            localCIDLength: clientID.count,
            initialProtector: keys.server,
            handshakeProtector: nil,
            applicationProtector: nil,
            largestReceived: [:]
        )
        guard case .initial(_, _, _, _, let frames) = packets?.first else {
            return false
        }
        return frames.contains {
            if case .connectionClose(false, QUICTransportErrorCode.invalidToken.rawValue, _, _) = $0
            {
                true
            }
            else {
                false
            }
        }
    }

    @Test("Without a policy, an Initial opens a session at once")
    func neverValidates() {
        let check = Self.listener(.never)
            .validateAddress(of: Self.initial(to: Self.original), from: Self.client)
        guard case .open(nil) = check else {
            Issue.record("expected a session without Retry, got \(check)")
            return
        }
    }

    @Test("A Retry token opens a session from its address, sent to the Retry's ID")
    func retryThenEcho() throws {
        let listener = Self.listener(.always)
        let first = listener.validateAddress(of: Self.initial(to: Self.original), from: Self.client)
        let (retrySCID, token) = try #require(
            Self.retry(in: first),
            "expected a Retry, got \(first)"
        )

        let echoed = listener.validateAddress(
            of: Self.initial(to: retrySCID, token: token),
            from: Self.client
        )
        guard case .open(let contents) = echoed else {
            Issue.record("expected the echoed token to open a session, got \(echoed)")
            return
        }
        #expect(contents?.originalDestinationConnectionID == Self.original)
        #expect(contents?.retrySourceConnectionID == retrySCID)

        // Sent to another ID than the Retry's: the token is ours, so INVALID_TOKEN (§8.1.3).
        let misdirected = listener.validateAddress(
            of: Self.initial(to: Self.original, token: token),
            from: Self.client
        )
        #expect(Self.isInvalidToken(misdirected, dcid: Self.original))

        // From another address the token is not recognized: the client is retried again.
        var elsewhere = Self.client
        elsewhere[7] = 2
        let moved = listener.validateAddress(
            of: Self.initial(to: retrySCID, token: token),
            from: elsewhere
        )
        guard case .reply(let datagram) = moved else {
            Issue.record("expected a Retry for a token from another address, got \(moved)")
            return
        }
        #expect(datagram.first.map { $0 & 0xF0 } == 0xF0)
    }
}
