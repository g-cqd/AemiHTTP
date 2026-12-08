import HTTPQUIC
import Testing

/// What a peer's ACK frame may claim (RFC 9000 §13.1, §19.3), and what processing it may cost.
@Suite("QUIC ACK frames are validated before they touch loss recovery")
struct QUICAckValidationTests {
    private static func recovery(sent numbers: ClosedRange<UInt64>) -> QUICLossRecovery {
        var recovery = QUICLossRecovery()
        for number in numbers {
            recovery.onPacketSent(
                space: .application,
                packetNumber: number,
                bytes: 1_200,
                ackEliciting: true,
                frames: [.maxData(number)]
            )
        }
        return recovery
    }

    @Test("Acknowledging a packet number never sent is PROTOCOL_VIOLATION (§13.1)")
    func ackOfUnsentPacketIsRejected() {
        var recovery = Self.recovery(sent: 0 ... 9)
        let refused = QUICProtocolError.transport(.protocolViolation, "ACK of an unsent packet")
        #expect(throws: refused) {
            _ = try recovery.validatedAck(
                space: .application,
                largest: 50,
                delay: .zero,
                firstRange: 0,
                extraRanges: [],
                sentUpTo: 10
            )
        }
    }

    @Test("A range reaching below packet 0 is FRAME_ENCODING_ERROR (§19.3.1)")
    func rangeBelowZeroIsRejected() {
        var recovery = Self.recovery(sent: 0 ... 9)
        #expect(throws: QUICProtocolError.self) {
            _ = try recovery.validatedAck(
                space: .application,
                largest: 5,
                delay: .zero,
                firstRange: 6,
                extraRanges: [],
                sentUpTo: 10
            )
        }
        #expect(throws: QUICProtocolError.self) {
            _ = try recovery.validatedAck(
                space: .application,
                largest: 9,
                delay: .zero,
                firstRange: 0,
                extraRanges: [QUICACKRange(gap: 20, length: 0)],
                sentUpTo: 10
            )
        }
    }

    @Test(
        "A valid ACK acknowledges exactly the packets in its ranges; the rest are lost or in flight"
    )
    func validAckAcknowledges() throws {
        var recovery = Self.recovery(sent: 0 ... 9)
        let outcome = try recovery.validatedAck(
            space: .application,
            largest: 9,
            delay: .zero,
            firstRange: 1,
            extraRanges: [QUICACKRange(gap: 1, length: 1)],
            sentUpTo: 10
        )
        // Ranges 8...9 and 4...5 are acknowledged. 0...3 and 6 are 3 or more below the largest
        // acknowledged, so loss detection declares them lost (RFC 9002 §6.1.1); 7 stays in flight.
        #expect(recovery.inFlightPacketNumbers(space: .application) == [7])
        #expect(outcome.newlyAckedBytes == 4 * 1_200)
        #expect(outcome.lostFrames.count == 5)
    }

    /// The fastest of five ACKs carrying the most ranges a frame may (256, every second packet from
    /// the top) over `packets` packets in flight.
    private static func ackTime(packets: UInt64) throws -> Duration {
        let ranges = QUICLossRecovery.maximumAckRanges
        var best = Duration.seconds(3_600)
        for _ in 0 ..< 5 {
            var recovery = recovery(sent: 0 ... packets)
            let extra = Array(repeating: QUICACKRange(gap: 0, length: 0), count: ranges - 1)
            let elapsed = try ContinuousClock()
                .measure {
                    _ = try recovery.validatedAck(
                        space: .application,
                        largest: packets,
                        delay: .zero,
                        firstRange: 0,
                        extraRanges: extra,
                        sentUpTo: packets + 1
                    )
                }
            best = min(best, elapsed)
        }
        return best
    }

    /// Growing the packets in flight 8-fold must grow the time about 8-fold.
    ///
    /// A walk quadratic in the packets would grow it 64-fold. The threshold sits between the two with room for a loaded
    /// machine; the ratio, not an absolute time, is what load cannot skew. The cap on ranges below
    /// bounds the other factor.
    @Test("Processing an ACK costs time linear in the packets in flight")
    func ackProcessingIsLinear() throws {
        let small = try Self.ackTime(packets: 2_500)
        let large = try Self.ackTime(packets: 20_000)
        let ratio = large / small
        #expect(ratio < 24, "growing the packets in flight 8-fold multiplied the time by \(ratio)")
    }

    @Test("The peer's ACK Delay field is scaled by its ack_delay_exponent (§19.3, §18.2)")
    func ackDelayIsScaled() {
        // 500 units at exponent 3 = 4,000 us = 4 ms.
        #expect(QUICLossRecovery.ackDelay(field: 500, exponent: 3) == .microseconds(4_000))
        #expect(QUICLossRecovery.ackDelay(field: 1, exponent: 20) == .microseconds(1 << 20))
        // An exponent above 20 is invalid (§18.2): clamped. A huge field saturates, never traps.
        #expect(QUICLossRecovery.ackDelay(field: 1, exponent: 63) == .microseconds(1 << 20))
        #expect(QUICLossRecovery.ackDelay(field: .max, exponent: 20) == .microseconds(Int64.max))
    }

    /// CWE-407: one ACK frame cannot make the receiver scan more than a bounded number of ranges, so
    /// matching packets against ranges costs at most a constant per packet (the unbounded walk took
    /// 25 s for one 5,000-range frame).
    @Test("At most 256 ranges of one ACK frame are read; later ranges acknowledge nothing")
    func ackRangesAreCapped() throws {
        let limit = QUICLossRecovery.maximumAckRanges
        let ranges = limit + 50
        // Single-packet ranges every second packet, from the top.
        let top = UInt64(2 * ranges)
        var recovery = Self.recovery(sent: 0 ... top)
        let outcome = try recovery.validatedAck(
            space: .application,
            largest: top,
            delay: .zero,
            firstRange: 0,
            extraRanges: Array(repeating: QUICACKRange(gap: 0, length: 0), count: ranges - 1),
            sentUpTo: top + 1
        )
        // Each range acknowledges one 1,200-byte packet; packets below the read ranges are lost, not
        // acknowledged (RFC 9002 §6.1.1).
        #expect(outcome.newlyAckedBytes == limit * 1_200)
    }
}
