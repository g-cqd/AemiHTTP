import HTTPQUIC
import Testing

@Suite("QUIC received packet numbers: duplicates and ACK ranges (RFC 9000 §12.3, §13.2, §19.3)")
struct QUICReceivedPacketsTests {
    @Test("A packet number seen before is reported as a duplicate")
    func duplicatesAreDetected() {
        var received = QUICReceivedPackets()
        let inserted1 = received.insert(5)
        #expect(inserted1)
        let inserted2 = received.insert(5)
        #expect(!inserted2)
        let inserted3 = received.insert(3)
        #expect(inserted3)
        let inserted4 = received.insert(3)
        #expect(!inserted4)
    }

    @Test("Contiguous numbers acknowledge as one range")
    func contiguousRange() {
        var received = QUICReceivedPackets()
        for number in 0 ... 9 { _ = received.insert(UInt64(number)) }
        #expect(received.ackFrame() == .ack(largest: 9, delay: 0, firstRange: 9, extraRanges: []))
    }

    @Test("Gaps are acknowledged as ranges, never as packets that did not arrive")
    func gapsBecomeRanges() {
        var received = QUICReceivedPackets()
        for number: UInt64 in [0, 1, 2, 5, 6, 9] { _ = received.insert(number) }
        // Ranges 9...9, 5...6, 0...2: gap = previous smallest - next largest - 2 (§19.3.1).
        let expected = QUICFrame.ack(
            largest: 9,
            delay: 0,
            firstRange: 0,
            extraRanges: [QUICACKRange(gap: 1, length: 1), QUICACKRange(gap: 1, length: 2)]
        )
        #expect(received.ackFrame() == expected)
    }

    @Test("A packet filling a gap merges the ranges around it")
    func fillingMerges() {
        var received = QUICReceivedPackets()
        for number: UInt64 in [1, 3] { _ = received.insert(number) }
        let inserted5 = received.insert(2)
        #expect(inserted5)
        #expect(received.ackFrame() == .ack(largest: 3, delay: 0, firstRange: 2, extraRanges: []))
    }

    @Test("Only the first packet received anywhere returns nil before any arrives")
    func emptyHasNoAck() {
        let received = QUICReceivedPackets()
        #expect(received.ackFrame() == nil)
        #expect(received.largest == nil)
    }

    @Test("Tracked ranges stay bounded; numbers below what is still tracked count as duplicates")
    func rangesAreBounded() {
        var received = QUICReceivedPackets()
        for number in stride(from: UInt64(0), to: 1_000, by: 2) { _ = received.insert(number) }
        guard case .ack(_, _, _, let extra) = received.ackFrame() else {
            Issue.record("expected an ACK frame")
            return
        }
        #expect(extra.count + 1 <= QUICReceivedPackets.maximumRanges)
        let inserted6 = received.insert(1)
        #expect(!inserted6)
        let inserted7 = received.insert(999)
        #expect(inserted7)
    }

    @Test("containsAll is true only when no number of the range is missing")
    func containsAllRanges() {
        var received = QUICReceivedPackets()
        for number: UInt64 in [1, 2, 3, 6] { _ = received.insert(number) }
        #expect(received.containsAll(1 ... 3))
        #expect(received.containsAll(6 ... 6))
        #expect(!received.containsAll(3 ... 4))
        #expect(!received.containsAll(0 ... 1))
        #expect(!received.containsAll(4 ... 5))
    }
}
