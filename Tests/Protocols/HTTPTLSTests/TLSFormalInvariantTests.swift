import Crypto
import Testing

@testable import HTTPTLS

@Suite("HTTPTLS Formal State-Machine & AemiAEAD/AemiMLKEM Invariants")
struct TLSFormalInvariantTests {
    @Test(
        "TLSRecordProtector enforces sequence limit, KeyUpdate ratchet, and uniform badRecordMac across all suites",
        arguments: [
            TLSCipherSuite.aes128GcmSha256,
            TLSCipherSuite.aes256GcmSha384,
            TLSCipherSuite.chaCha20Poly1305Sha256
        ]
    )
    func recordProtectorSafetyAndRatchet(suite: TLSCipherSuite) throws {
        let secret = SymmetricKey(data: [UInt8](repeating: 0x42, count: suite.hash.digestByteCount))
        var sender = TLSRecordProtector(suite: suite, trafficSecret: secret)
        var receiver = TLSRecordProtector(suite: suite, trafficSecret: secret)

        // Round-trip seal & open on AemiAEAD
        var wire: [UInt8] = []
        let payload = Array("verified-tls13-record-payload".utf8)
        try sender.seal(type: .applicationData, fragment: payload[...], into: &wire)
        let header = wire[0 ..< 5]
        let body = wire[5 ..< wire.count]
        let opened = try receiver.open(header: header, body: body)
        #expect(opened.type == .applicationData)
        #expect(opened.content == payload)
        #expect(sender.sequenceNumber == 1)
        #expect(receiver.sequenceNumber == 1)

        // Uniform badRecordMac on tampered tag or truncated body
        var tamperedBody = Array(body)
        tamperedBody[tamperedBody.count - 1] ^= 0x01
        #expect(throws: TLSRecordError.badRecordMac) {
            _ = try receiver.open(header: header, body: tamperedBody[...])
        }
        #expect(throws: TLSRecordError.badRecordMac) {
            _ = try receiver.open(header: header, body: ArraySlice<UInt8>([0x01, 0x02]))
        }

        // Sequence limit & KeyUpdate margin invariant (RFC 8446 §5.5)
        sender.sequenceNumber = suite.protectionSoftLimit - TLSRecordProtector.keyUpdateMargin
        #expect(sender.needsKeyUpdate == true)
        sender.sequenceNumber = suite.protectionSoftLimit
        #expect(throws: TLSRecordError.recordLimitReached) {
            var tmp: [UInt8] = []
            try sender.seal(type: .applicationData, fragment: payload[...], into: &tmp)
        }

        // KeyUpdate ratchet resets sequence to 0, increments generation, and derives fresh keys
        sender.ratchet()
        receiver.ratchet()
        #expect(sender.sequenceNumber == 0)
        #expect(sender.generation == 1)
        #expect(receiver.generation == 1)

        var wire2: [UInt8] = []
        try sender.seal(type: .applicationData, fragment: payload[...], into: &wire2)
        #expect(wire2 != wire)
        let opened2 = try receiver.open(header: wire2[0 ..< 5], body: wire2[5 ..< wire2.count])
        #expect(opened2.content == payload)
    }

    @Test(
        "Hybrid post-quantum key exchange works via AemiMLKEM for X25519MLKEM768 and SecP256r1MLKEM768"
    )
    func hybridPostQuantumKeyExchangeViaAemiMLKEM() throws {
        for group in [TLSNamedGroup.x25519MLKEM768, TLSNamedGroup.secp256r1MLKEM768] {
            let clientPriv = (0 ..< 96).map { UInt8(($0 * 29 + Int(group.rawValue)) & 0xff) }
            let serverPriv = (0 ..< 96).map { UInt8(($0 * 41 + 7) & 0xff) }

            let clientShare = try TLSKeyExchange.clientPublicShare(
                group: group, privateKey: clientPriv
            )
            let (serverShare, serverSecret) = try TLSKeyExchange.serverRespond(
                group: group, privateKey: serverPriv, clientShare: clientShare
            )
            let clientSecret = try TLSKeyExchange.clientSharedSecret(
                group: group, privateKey: clientPriv, serverShare: serverShare
            )
            let sBytes = unsafe serverSecret.withUnsafeBytes { unsafe Array($0) }
            let cBytes = unsafe clientSecret.withUnsafeBytes { unsafe Array($0) }
            #expect(sBytes.count == 64)
            #expect(cBytes == sBytes)
        }
    }

    @Test("TLSClientHandshakeState strictly gates every RFC 8446 §A.1 message type")
    func clientHandshakeStateMessageGating() {
        #expect(TLSClientHandshakeState.idle.accepts(.serverHello) == false)
        #expect(TLSClientHandshakeState.closed.accepts(.serverHello) == false)
        #expect(TLSClientHandshakeState.closed.accepts(.finished) == false)
        #expect(TLSClientHandshakeState.expectingServerHello.accepts(.serverHello) == true)
        #expect(TLSClientHandshakeState.expectingServerHello.accepts(.finished) == false)
        #expect(TLSClientHandshakeState.expectingEncryptedExtensions.accepts(.certificate) == false)
        #expect(TLSClientHandshakeState.expectingServerCertificate.accepts(.finished) == false)
        #expect(
            TLSClientHandshakeState.expectingServerCertificateVerify.accepts(.finished) == false
        )
        #expect(TLSClientHandshakeState.expectingServerFinished.accepts(.finished) == true)
        #expect(TLSClientHandshakeState.connected.accepts(.keyUpdate) == true)
        #expect(TLSClientHandshakeState.connected.accepts(.newSessionTicket) == true)
        #expect(TLSClientHandshakeState.connected.accepts(.certificate) == false)
    }
}
