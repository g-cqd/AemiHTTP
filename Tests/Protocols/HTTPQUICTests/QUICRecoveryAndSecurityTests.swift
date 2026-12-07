import Crypto
import HTTPQUIC
import HTTPTLS
import Testing

@Suite("QUIC RFC 9001 Retry & Key Phase + RFC 9002 Loss Recovery & NewReno")
struct QUICRecoveryAndSecurityTests {
    private static func hex(_ s: String) -> [UInt8] {
        let clean = s.filter { !$0.isWhitespace }
        var out: [UInt8] = []
        var i = clean.startIndex
        while i < clean.endIndex {
            let next = clean.index(i, offsetBy: 2)
            out.append(UInt8(clean[i ..< next], radix: 16) ?? 0)
            i = next
        }
        return out
    }

    @Test(
        "RFC 9001 Appendix A.4 exact Retry Integrity Tag matches and rejects tampered Retry packets"
    )
    func rfc9001AppendixA4RetryVector() throws {
        // RFC 9001 Appendix A.4 exact Retry packet & original DCID
        let odcid = Self.hex("8394c8f03e515708")
        let fullRetry = Self.hex(
            """
            ff000000 010008f0 67a5502a 4262b574 6f6b656e
            04a265ba 2eff4d82 9058fb3f 0f2496ba
            """
        )
        let withoutTag = Array(fullRetry.dropLast(16))
        let expectedTag = Array(fullRetry.suffix(16))

        let computed = try QUICPacketProtection.retryIntegrityTag(
            originalDestinationConnectionID: odcid,
            retryPacketWithoutTag: withoutTag
        )
        #expect(computed == expectedTag)
        #expect(
            QUICPacketProtection.verifyRetryPacket(
                fullRetry,
                originalDestinationConnectionID: odcid
            )
        )

        var tampered = fullRetry
        tampered[18] ^= 0x01
        #expect(
            !QUICPacketProtection.verifyRetryPacket(
                tampered,
                originalDestinationConnectionID: odcid
            )
        )
    }

    @Test(
        "RFC 9001 §6 1-RTT Key Phase update rotates key & IV while preserving header protection key"
    )
    func rfc9001KeyPhaseUpdate() throws {
        let secret = SymmetricKey(data: [UInt8](repeating: 0x42, count: 32))
        let phase0 = QUICPacketProtection(suite: .aes128GcmSha256, trafficSecret: secret)
        let phase1 = phase0.updatedKeyPhase()

        // Key and IV MUST rotate; header protection key MUST remain unchanged (RFC 9001 §6.1)
        #expect(phase1.keyBytes != phase0.keyBytes)
        #expect(phase1.ivBytes != phase0.ivBytes)
        #expect(phase1.hpBytes == phase0.hpBytes)

        // Encode short header under keyPhase = true, decode with phase1
        let dcid: [UInt8] = [1, 2, 3, 4]
        let wire = try QUICPacketCodec.encodeShortHeader(
            dcid: dcid,
            packetNumber: 7,
            keyPhase: true,
            frames: [.ping],
            protector: phase1
        )
        let decoded = try QUICPacketCodec.decodeDatagram(
            wire,
            localCIDLength: 4,
            initialProtector: nil,
            handshakeProtector: nil,
            applicationProtector: phase0,
            nextApplicationProtector: phase1,
            currentKeyPhase: false,
            largestReceived: [.application: 6]
        )
        #expect(decoded.count == 1)
        if case .shortHeader(let pn, let keyPhase, let frames) = decoded[0] {
            #expect(pn == 7)
            #expect(keyPhase == true)
            #expect(frames == [.ping])
        }
        else {
            Issue.record("expected shortHeader packet")
        }
    }

    @Test("RFC 9002 RTT estimation, packet-threshold loss detection, PTO backoff, and NewReno cwnd")
    func rfc9002LossRecoveryAndCongestion() throws {
        var recovery = QUICLossRecovery()
        let t0 = ContinuousClock.now
        let initialCwnd = recovery.congestionWindow
        #expect(initialCwnd >= 12_000)

        // Send 5 packets (pn 0..4), 1200 bytes each
        for pn: UInt64 in 0 ..< 5 {
            recovery.onPacketSent(
                space: .application,
                packetNumber: pn,
                bytes: 1_200,
                ackEliciting: true,
                frames: [.stream(id: 0, offset: pn * 1_000, fin: false, data: [UInt8(pn)])],
                now: t0.advanced(by: .milliseconds(Int(pn)))
            )
        }
        #expect(recovery.bytesInFlight == 6_000)

        // ACK pn 2..4 (50ms RTT) -> pn 0 and pn 1 are >= 3 packets behind largestAcked (4), so declared lost!
        let outcome = try recovery.validatedAck(
            space: .application,
            largest: 4,
            delay: .milliseconds(5),
            firstRange: 2,
            extraRanges: [],
            sentUpTo: 5,
            now: t0.advanced(by: .milliseconds(54))
        )
        #expect(outcome.lostFrames.count == 2)
        // NewReno halves cwnd on loss event (RFC 9002 §7.3.2)
        #expect(recovery.congestionWindow < initialCwnd)
        #expect(recovery.congestionWindow >= recovery.minimumWindow)
        #expect(recovery.smoothedRTT < .milliseconds(100))

        // Slow start / congestion avoidance grows cwnd when later packets are cleanly ACKed
        let afterLossCwnd = recovery.congestionWindow
        recovery.onPacketSent(
            space: .application,
            packetNumber: 5,
            bytes: 1_200,
            ackEliciting: true,
            frames: [.ping],
            now: t0.advanced(by: .milliseconds(100))
        )
        _ = try recovery.validatedAck(
            space: .application,
            largest: 5,
            delay: .zero,
            firstRange: 0,
            extraRanges: [],
            sentUpTo: 6,
            now: t0.advanced(by: .milliseconds(150))
        )
        #expect(recovery.congestionWindow > afterLossCwnd)

        // PTO doubles on consecutive timeouts
        let pto0 = recovery.ptoDuration(for: .application)
        recovery.onPTOExpired()
        let pto1 = recovery.ptoDuration(for: .application)
        #expect(pto1 == pto0 * 2)
    }
}
