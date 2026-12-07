import HTTPQUIC
import Testing

@Suite("QUIC ACK timing: every second packet, out of order at once, else within max_ack_delay")
struct QUICAckScheduleTests {
    private static let start = ContinuousClock.now

    private static func schedule() -> QUICAckSchedule {
        QUICAckSchedule(maxAckDelay: .milliseconds(25))
    }

    @Test("One in-order ack-eliciting packet waits for the delay deadline (RFC 9000 §13.2.1)")
    func singlePacketWaits() {
        var schedule = Self.schedule()
        schedule.received(isAckEliciting: true, inOrder: true, isLargest: true, at: Self.start)
        #expect(!schedule.isDue(at: Self.start))
        #expect(schedule.deadline == Self.start + .milliseconds(25))
        #expect(schedule.isDue(at: Self.start + .milliseconds(25)))
    }

    @Test("A second ack-eliciting packet makes the ACK due at once (RFC 9000 §13.2.2)")
    func secondPacketIsDue() {
        var schedule = Self.schedule()
        schedule.received(isAckEliciting: true, inOrder: true, isLargest: true, at: Self.start)
        schedule.received(isAckEliciting: true, inOrder: true, isLargest: true, at: Self.start)
        #expect(schedule.isDue(at: Self.start))
    }

    @Test("An out-of-order ack-eliciting packet makes the ACK due at once (RFC 9000 §13.2.1)")
    func outOfOrderIsDue() {
        var schedule = Self.schedule()
        schedule.received(isAckEliciting: true, inOrder: false, isLargest: true, at: Self.start)
        #expect(schedule.isDue(at: Self.start))
    }

    @Test("Packets that do not elicit an ACK never make one due")
    func nonElicitingNeverDue() {
        var schedule = Self.schedule()
        for _ in 0 ..< 5 {
            schedule.received(isAckEliciting: false, inOrder: true, isLargest: true, at: Self.start)
        }
        #expect(!schedule.isDue(at: Self.start + .seconds(1)))
        #expect(schedule.deadline == nil)
    }

    @Test("Sending an ACK clears what was owed")
    func ackClears() {
        var schedule = Self.schedule()
        schedule.received(isAckEliciting: true, inOrder: false, isLargest: true, at: Self.start)
        schedule.acknowledged()
        #expect(!schedule.isDue(at: Self.start + .seconds(1)))
        #expect(schedule.deadline == nil)
    }

    @Test("The ACK Delay field reports the time since the largest packet, in 8 us units")
    func delayField() {
        var schedule = Self.schedule()
        schedule.received(isAckEliciting: true, inOrder: true, isLargest: true, at: Self.start)
        // 4 ms = 4,000 us; ack_delay_exponent 3 divides by 8 (RFC 9000 §19.3, §18.2).
        #expect(schedule.delayField(at: Self.start + .milliseconds(4), exponent: 3) == 500)
        #expect(schedule.delayField(at: Self.start, exponent: 3) == 0)
    }
}
