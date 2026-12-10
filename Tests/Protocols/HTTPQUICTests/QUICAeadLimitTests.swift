import Crypto
import HTTPCore
import HTTPTLS
import HTTPTransport
import Testing

@testable import HTTPQUIC

@Suite("QUIC RFC 9001 §6.6 AEAD Confidentiality, Integrity & 62-bit PN Limits")
struct QUICAeadLimitTests {
    private struct HarnessSendState: PortableQUICSendState {
        var closed = false
        var peerConnectionID: [UInt8] = [1, 2, 3, 4, 5, 6, 7, 8]
        var localConnectionID: [UInt8] = [8, 7, 6, 5, 4, 3, 2, 1]
        var initialSend: QUICPacketProtection
        var initialReceive: QUICPacketProtection
        var handshakeSend: QUICPacketProtection?
        var handshakeReceive: QUICPacketProtection?
        var applicationSend: QUICPacketProtection?
        var applicationReceive: QUICPacketProtection?
        var applicationReceiveNext: QUICPacketProtection?
        var initialToken: [UInt8] = []
        var sendKeyPhase = false
        var receiveKeyPhase = false
        var handshakeComplete = true
        var idle = QUICIdleTimer(
            idleTimeout: .seconds(30),
            handshakeTimeout: .seconds(10),
            now: .now
        )
        var transport: PortableQUICTransportState

        init(suite: TLSCipherSuite) {
            let secret = SymmetricKey(
                data: [UInt8](repeating: 0x33, count: suite.hash.digestByteCount)
            )
            let prot = QUICPacketProtection(suite: suite, trafficSecret: secret)
            self.initialSend = prot
            self.initialReceive = prot
            self.applicationSend = prot
            self.applicationReceive = prot
            self.applicationReceiveNext = prot.updatedKeyPhase()
            self.transport = PortableQUICTransportState(
                isServer: false,
                limits: QUICTransportParameters()
            )
        }
    }

    @Test("Rejects packet numbers past RFC 9000 §12.3 62-bit ceiling (2^62 - 1) on seal and open")
    func rejectsPacketNumbersPast62BitCeiling() throws {
        let secret = SymmetricKey(data: [UInt8](repeating: 0x11, count: 32))
        let prot = QUICPacketProtection(suite: .aes128GcmSha256, trafficSecret: secret)
        let header: [UInt8] = [0x40, 1, 2, 3, 4]
        let payload: [UInt8] = [0x01, 0x02, 0x03]

        let sealed = try prot.seal(
            plaintext: payload,
            header: header,
            packetNumber: QUICPacketProtection.maxPacketNumber
        )
        let opened = try prot.open(
            ciphertext: sealed,
            header: header,
            packetNumber: QUICPacketProtection.maxPacketNumber
        )
        #expect(opened == payload)

        let overflowPN = QUICPacketProtection.maxPacketNumber + 1
        #expect(throws: QUICProtocolError.self) {
            _ = try prot.seal(plaintext: payload, header: header, packetNumber: overflowPN)
        }
        #expect(throws: QUICProtocolError.self) {
            _ = try prot.open(ciphertext: sealed, header: header, packetNumber: overflowPN)
        }
    }

    @Test(
        "Proactively triggers RFC 9001 §6.1 Key Update when confidentiality limit (2^23) is reached"
    )
    func confidentialityLimitTriggersKeyUpdate() throws {
        var state = HarnessSendState(suite: .aes128GcmSha256)
        let initialProt = try #require(state.applicationSend)
        let initialKeyBytes = initialProt.keyBytes

        state.transport.applicationPacketsEncrypted = initialProt.confidentialityLimit
        #expect(state.sendKeyPhase == false)

        _ = try state.sealApplication([.ping], tracking: [.ping], protector: initialProt)

        #expect(state.sendKeyPhase == true)
        #expect(state.applicationSend?.keyBytes != initialKeyBytes)
        #expect(state.transport.applicationPacketsEncrypted == 1)
    }

    @Test(
        "Closes with AEAD_LIMIT_REACHED (0x0f) once RFC 9001 §6.6 integrity failure limit is reached"
    )
    func integrityLimitClosesWithAeadLimitReached() throws {
        var state = HarnessSendState(suite: .chaCha20Poly1305Sha256)
        let limit = QUICPacketProtection.integrityLimit(for: .chaCha20Poly1305Sha256)
        #expect(limit == (1 << 36))

        try state.recordDecryptionFailures(limit - 1, suite: .chaCha20Poly1305Sha256)
        #expect(state.transport.failedDecryptions == limit - 1)

        do {
            try state.recordDecryptionFailures(1, suite: .chaCha20Poly1305Sha256)
            Issue.record("expected AEAD_LIMIT_REACHED transport error")
        }
        catch QUICProtocolError.transport(let code, _) {
            #expect(code == .aeadLimitReached)
            #expect(code.rawValue == 0x0F)
        }
    }

    @Test(
        "Generated formal TLS 1.3 state-transition tables reject illegal shortcuts and terminal escapes"
    )
    func formalTLSHandshakeAutomataRejectIllegalEdges() {
        #expect(
            QUICTransportErrorCode.aeadLimitReached.rawValue
                == QUICFormalLimits.aeadLimitReachedRawValue)

        // Server RFC 8446 §A.2 forbidden edges
        #expect(TLSServerHandshakeState.expectingClientHello.canTransition(to: .connected) == false)
        #expect(
            TLSServerHandshakeState.expectingRetriedClientHello.canTransition(
                to: .expectingRetriedClientHello
            ) == false
        )
        #expect(TLSServerHandshakeState.closed.canTransition(to: .connected) == false)
        #expect(
            TLSServerHandshakeState.failed(.invalidFinished).canTransition(to: .connected) == false
        )
        #expect(
            TLSServerHandshakeState.expectingClientFinished.canTransition(to: .connected) == true)

        // Client RFC 8446 §A.1 forbidden edges
        #expect(TLSClientHandshakeState.idle.canTransition(to: .connected) == false)
        #expect(
            TLSClientHandshakeState.expectingRetriedServerHello.canTransition(
                to: .expectingRetriedServerHello
            ) == false
        )
        #expect(TLSClientHandshakeState.closed.canTransition(to: .connected) == false)
        #expect(
            TLSClientHandshakeState.expectingServerFinished.canTransition(to: .connected) == true)
    }

    private static func stubStream(_ id: QUICStreamID) -> PortableQUICStream {
        PortableQUICStream(
            id: id,
            direction: .bidirectional,
            send: { _, _, _ in
                // Unused in control-frame flood test.
            },
            reset: { _, _ in
                // Unused in control-frame flood test.
            }
        )
    }

    @Test("QUIC rolling control-frame flood budget closes with PROTOCOL_VIOLATION and redacts keys")
    func quicControlFrameFloodBudgetEnforcesCap() throws {
        var state = HarnessSendState(suite: .aes128GcmSha256)
        state.transport = PortableQUICTransportState(
            isServer: true,
            limits: QUICTransportParameters(),
            maxControlFramesPerInterval: 3,
            controlFrameIntervalNanos: 1_000_000_000
        ) { 500 }

        _ = try state.applyFrames(
            [.ping, .ping, .ping],
            space: .application,
            role: .server,
            makeStream: Self.stubStream
        )

        do {
            _ = try state.applyFrames(
                [.ping],
                space: .application,
                role: .server,
                makeStream: Self.stubStream
            )
            Issue.record("expected PROTOCOL_VIOLATION on QUIC control-frame flood")
        }
        catch QUICProtocolError.transport(let code, _) {
            #expect(code == .protocolViolation)
        }

        #expect(String(describing: state.initialSend).contains("redacted"))
        #expect(TLSServerHandshakeState.closed.isTerminal)
        #expect(TLSClientHandshakeState.closed.isTerminal)
        #expect(!TLSClientHandshakeState.connected.isTerminal)
    }
}
