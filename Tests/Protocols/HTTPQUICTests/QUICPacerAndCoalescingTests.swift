//
//  QUICPacerAndCoalescingTests.swift
//  HTTPQUICTests
//
//  RFC 9002 §7.7 packet pacing (`QUICPacer`) and 1-RTT STREAM frame coalescing in
//  `PortableQUICSendState.sealQueuedStreamData()`.
//

import HTTPCore
import Synchronization
import Testing

@testable import HTTPQUIC

@Suite("QUIC packet pacing (RFC 9002 §7.7) and STREAM frame coalescing")
struct QUICPacerAndCoalescingTests {
    @Test(
        "Pacer allows a 10-packet initial burst immediately, then paces at 1.25 * cwnd / smoothedRTT"
    )
    func pacerBurstThenRateLimit() {
        var pacer = QUICPacer()
        let start = ContinuousClock.now
        let cwnd = 60_000
        let rtt: Duration = .milliseconds(60)  // rate = 1.25 * 60,000 / 0.060 = 1,250,000 B/s

        let initial = pacer.budget(cwnd: cwnd, smoothedRTT: rtt, at: start)
        #expect(initial.allowance == QUICPacer.defaultBurstBytes)
        #expect(initial.nextSend == nil)

        // Spend the full 10-packet burst.
        pacer.recordSent(QUICPacer.defaultBurstBytes, cwnd: cwnd, smoothedRTT: rtt, at: start)
        let depleted = pacer.budget(cwnd: cwnd, smoothedRTT: rtt, at: start)
        #expect(depleted.allowance == 0)
        #expect(depleted.nextSend != nil)

        // After 10 ms at 1.25 MB/s, 12,500 B refill (capped at 12,000 B burst).
        let refilled = pacer.budget(cwnd: cwnd, smoothedRTT: rtt, at: start + .milliseconds(10))
        #expect(refilled.allowance == QUICPacer.defaultBurstBytes)
        #expect(refilled.nextSend == nil)
    }

    @Test("Sub-millisecond loopback paths never defer to a pacing timer")
    func loopbackNeverDefers() {
        var pacer = QUICPacer()
        let start = ContinuousClock.now
        let cwnd = 60_000
        let loopbackRTT: Duration = .microseconds(200)

        pacer.recordSent(
            QUICPacer.defaultBurstBytes * 2,
            cwnd: cwnd,
            smoothedRTT: loopbackRTT,
            at: start
        )
        let after = pacer.budget(cwnd: cwnd, smoothedRTT: loopbackRTT, at: start)
        #expect(after.allowance >= cwnd)
        #expect(after.nextSend == nil)
    }

    @Test(
        "Multiple small STREAM frames across concurrent streams coalesce into a single 1-RTT packet"
    )
    func smallStreamFramesCoalesceIntoOnePacket() throws {
        let server = OneRTTServer.make(peerStreamCredit: 1 << 20)
        // Queue 8 concurrent 80-byte responses before flushing (8 * (19 + 80) = 792 B <= 1,150 B).
        let (packets, nextPacing) = try server.connection.core.withLock { st in
            for index in 0 ..< 8 {
                let sid = QUICStreamID(UInt64(index * 4))
                st.transport.sendQueue.peerGranted(stream: sid, upTo: 1 << 16)
                st.transport.sendQueue.enqueue(
                    [UInt8](repeating: UInt8(0x41 + index), count: 80),
                    on: sid,
                    fin: true
                )
            }
            return try st.sealQueuedStreamData()
        }
        #expect(nextPacing == nil)
        #expect(
            packets.count == 1,
            "expected 8 small STREAM frames to coalesce into 1 packet, got \(packets.count)")
        #expect(
            packets[0].count <= 1_232, "coalesced packet must fit 1,280 B with IPv6 + UDP headers")

        // Every stream's exact payload and FIN must be present inside that single packet.
        let decoded = server.frames(of: packets[0])
        var seenStreams: Set<UInt64> = []
        for case .stream(let id, _, let fin, let data) in decoded {
            #expect(data.count == 80)
            #expect(fin)
            seenStreams.insert(id)
        }
        #expect(seenStreams.count == 8)
    }

    @Test("Coalescing respects the 1,280-byte path budget and splits when frames would overflow")
    func coalescingSplitsAtPathLimit() throws {
        let server = OneRTTServer.make(peerStreamCredit: 1 << 20)
        // 4 streams × 400 B each: 2 fit in one packet (2 * 419 = 838 <= 1,150), 3rd spills (1,257 > 1,150).
        let (packets, _) = try server.connection.core.withLock { st in
            for index in 0 ..< 4 {
                let sid = QUICStreamID(UInt64(index * 4))
                st.transport.sendQueue.peerGranted(stream: sid, upTo: 1 << 16)
                st.transport.sendQueue.enqueue(
                    [UInt8](repeating: UInt8(0x61 + index), count: 400),
                    on: sid,
                    fin: true
                )
            }
            return try st.sealQueuedStreamData()
        }
        #expect(
            packets.count == 2,
            "expected 4 x 400 B frames to split into 2 packets, got \(packets.count)")
        for packet in packets {
            #expect(packet.count <= 1_232, "packet \(packet.count) B exceeds 1,280 - IPv6/UDP")
        }
    }
}
