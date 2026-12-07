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

    @Test("Processing an ACK costs time in its ranges and in-flight packets, not their product")
    func ackProcessingIsLinear() throws {
        var recovery = Self.recovery(sent: 0 ... 20_000)
        // 5,000 single-packet ranges over 20,000 in-flight packets: a product would be 10^8 checks.
        let ranges = Array(repeating: QUICACKRange(gap: 1, length: 0), count: 5_000)
        let clock = ContinuousClock()
        let elapsed = try clock.measure {
            _ = try recovery.validatedAck(
                space: .application,
                largest: 20_000,
                delay: .zero,
                firstRange: 0,
                extraRanges: ranges,
                sentUpTo: 20_001
            )
        }
        #expect(elapsed < .milliseconds(200))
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
}
