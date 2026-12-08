import HTTPQUIC
import Testing

/// RFC 9000 §13.2.1 and §13.2.2 (`docs/standards/rfc9000.txt`): when a receiver acknowledges at
/// once, and when it may wait up to max_ack_delay.
@Suite("QUIC ACK timing: every second packet, out of order at once, else within max_ack_delay")
struct QUICAckScheduleTests {
    private static let start = ContinuousClock.now

    /// A receiver: the packets it holds and its ACK schedule, fed together as a connection does.
    private struct Receiver {
        var packets = QUICReceivedPackets()
        var schedule = QUICAckSchedule(maxAckDelay: .milliseconds(25))

        mutating func receive(_ number: UInt64, eliciting: Bool = true) {
            let previousLargest = packets.largest
            _ = packets.insert(number)
            schedule.received(
                number,
                isAckEliciting: eliciting,
                isLargest: previousLargest.map { number > $0 } ?? true,
                received: packets,
                at: QUICAckScheduleTests.start
            )
        }
    }

    @Test("One in-order ack-eliciting packet waits for the delay deadline (§13.2.1)")
    func singlePacketWaits() {
        var receiver = Receiver()
        receiver.receive(0)
        #expect(!receiver.schedule.isDue(at: Self.start))
        #expect(receiver.schedule.deadline == Self.start + .milliseconds(25))
        #expect(receiver.schedule.isDue(at: Self.start + .milliseconds(25)))
    }

    @Test("A second ack-eliciting packet makes the ACK due at once (§13.2.2)")
    func secondPacketIsDue() {
        var receiver = Receiver()
        receiver.receive(0)
        receiver.receive(1)
        #expect(receiver.schedule.isDue(at: Self.start))
    }

    @Test("A packet below a received ack-eliciting one is acknowledged at once (§13.2.1)")
    func reorderedPacketIsDue() {
        var receiver = Receiver()
        receiver.receive(3)
        receiver.schedule.acknowledged()
        receiver.receive(2)
        #expect(receiver.schedule.isDue(at: Self.start))
    }

    @Test("A packet after a gap since the largest ack-eliciting one is acknowledged at once")
    func gapIsDue() {
        var receiver = Receiver()
        receiver.receive(5)
        receiver.schedule.acknowledged()
        receiver.receive(7, eliciting: false)
        receiver.receive(8)
        // Packet 6 is missing between 5 and 8, though 8 follows 7 (§13.2.1).
        #expect(receiver.schedule.isDue(at: Self.start))
    }

    @Test("Packets that did not elicit an ACK in between are not a gap")
    func nonElicitingInBetweenIsNoGap() {
        var receiver = Receiver()
        receiver.receive(5)
        receiver.schedule.acknowledged()
        receiver.receive(6, eliciting: false)
        receiver.receive(7)
        #expect(!receiver.schedule.isDue(at: Self.start))
    }

    @Test("Packets that do not elicit an ACK never make one due")
    func nonElicitingNeverDue() {
        var receiver = Receiver()
        for number: UInt64 in 0 ..< 5 { receiver.receive(number, eliciting: false) }
        #expect(!receiver.schedule.isDue(at: Self.start + .seconds(1)))
        #expect(receiver.schedule.deadline == nil)
    }

    @Test("Sending an ACK clears what was owed")
    func ackClears() {
        var receiver = Receiver()
        receiver.receive(0)
        receiver.receive(1)
        receiver.schedule.acknowledged()
        #expect(!receiver.schedule.isDue(at: Self.start + .seconds(1)))
        #expect(receiver.schedule.deadline == nil)
    }

    @Test("The ACK Delay field reports the time since the largest packet, in 8 us units")
    func delayField() {
        var receiver = Receiver()
        receiver.receive(0)
        // 4 ms = 4,000 us; ack_delay_exponent 3 divides by 8 (§19.3, §18.2).
        let field = receiver.schedule.delayField(at: Self.start + .milliseconds(4), exponent: 3)
        #expect(field == 500)
        #expect(receiver.schedule.delayField(at: Self.start, exponent: 3) == 0)
    }
}
