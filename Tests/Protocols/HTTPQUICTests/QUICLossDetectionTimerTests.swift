import HTTPQUIC
import Testing

/// RFC 9002 §6.1.2, §6.2 and Appendix A.8–A.9 (`docs/standards/rfc9002.txt`): when the loss
/// detection timer fires and what it does.
@Suite("QUIC loss detection timer: time threshold and probe timeout")
struct QUICLossDetectionTimerTests {
    private static let start = ContinuousClock.now

    private static func sent(
        _ numbers: [UInt64],
        at time: ContinuousClock.Instant = start,
        into recovery: inout QUICLossRecovery
    ) {
        for number in numbers {
            recovery.onPacketSent(
                space: .application,
                packetNumber: number,
                bytes: 1_200,
                ackEliciting: true,
                frames: [.maxData(number)],
                now: time
            )
        }
    }

    /// Sends packets 0 and 1 at `start` and acknowledges only 1, 10 ms later.
    private static func sendTwoAckSecond(into recovery: inout QUICLossRecovery) throws {
        sent([0, 1], into: &recovery)
        _ = try recovery.validatedAck(
            space: .application,
            largest: 1,
            delay: .zero,
            firstRange: 0,
            extraRanges: [],
            sentUpTo: 2,
            now: start + .milliseconds(10)
        )
    }

    @Test("Nothing in flight arms no timer")
    func idleHasNoDeadline() {
        let recovery = QUICLossRecovery()
        #expect(recovery.lossDetectionDeadline(handshakeConfirmed: true) == nil)
    }

    @Test("An unacknowledged tail arms the probe timeout from the last ack-eliciting packet")
    func tailArmsProbeTimeout() {
        var recovery = QUICLossRecovery()
        Self.sent([0], into: &recovery)
        let armed = recovery.lossDetectionDeadline(handshakeConfirmed: true)
        #expect(armed?.event == .probe(.application))
        #expect(armed?.deadline == Self.start + recovery.ptoDuration(for: .application))
    }

    @Test("The 1-RTT probe timeout is not armed before the handshake is confirmed (A.8)")
    func applicationWaitsForConfirmation() {
        var recovery = QUICLossRecovery()
        Self.sent([0], into: &recovery)
        #expect(recovery.lossDetectionDeadline(handshakeConfirmed: false) == nil)
    }

    @Test("A packet below an acknowledged one arms the time threshold, which wins over the probe")
    func timeThresholdArmsFirst() throws {
        var recovery = QUICLossRecovery()
        try Self.sendTwoAckSecond(into: &recovery)
        let armed = recovery.lossDetectionDeadline(handshakeConfirmed: true)
        #expect(armed?.event == .timeThreshold(.application))
        // 9/8 of max(latest RTT 10 ms, smoothed RTT 10 ms) after packet 0 was sent.
        #expect(armed?.deadline == Self.start + .microseconds(11_250))
    }

    @Test("A time-threshold timeout declares the packet lost and returns its frames")
    func timeThresholdTimeoutLosesThePacket() throws {
        var recovery = QUICLossRecovery()
        try Self.sendTwoAckSecond(into: &recovery)
        let outcome = recovery.onLossDetectionTimeout(
            handshakeConfirmed: true,
            now: Self.start + .milliseconds(12)
        )
        #expect(outcome == [.lost(.application, frames: [.maxData(0)])])
        #expect(recovery.inFlightPacketNumbers(space: .application).isEmpty)
        #expect(recovery.ptoCount == 0)
    }

    @Test("A probe timeout backs off and asks to resend the oldest unacknowledged frames")
    func probeTimeoutBacksOff() {
        var recovery = QUICLossRecovery()
        Self.sent([0, 1], into: &recovery)
        let first = recovery.lossDetectionDeadline(handshakeConfirmed: true)
        let outcome = recovery.onLossDetectionTimeout(
            handshakeConfirmed: true,
            now: first?.deadline ?? Self.start
        )
        #expect(outcome == [.probe(.application, frames: [.maxData(0)])])
        #expect(recovery.ptoCount == 1)
        // The next probe timeout is twice as long, still measured from the last packet sent.
        let backedOff = recovery.lossDetectionDeadline(handshakeConfirmed: true)
        let firstWait = (first?.deadline ?? Self.start) - Self.start
        #expect(backedOff?.deadline == Self.start + firstWait * 2)
    }

    @Test("A timeout before the deadline does nothing")
    func earlyTimeoutIsIgnored() {
        var recovery = QUICLossRecovery()
        Self.sent([0], into: &recovery)
        #expect(recovery.onLossDetectionTimeout(handshakeConfirmed: true, now: Self.start).isEmpty)
        #expect(recovery.ptoCount == 0)
    }

    @Test("Initial and Handshake probe timeouts leave out max_ack_delay (§6.2.1)")
    func handshakeProbeOmitsAckDelay() {
        let recovery = QUICLossRecovery(maxAckDelay: .milliseconds(25))
        #expect(
            recovery.ptoDuration(for: .application)
                == recovery.ptoDuration(for: .handshake) + .milliseconds(25)
        )
    }

    @Test(
        "A client not yet validated probes with nothing in flight, so the handshake cannot deadlock"
    )
    func antiDeadlockProbe() throws {
        var recovery = QUICLossRecovery()
        recovery.onPacketSent(
            space: .initial,
            packetNumber: 0,
            bytes: 1_200,
            ackEliciting: true,
            frames: [.crypto(offset: 0, data: [1])],
            now: Self.start
        )
        _ = try recovery.validatedAck(
            space: .initial,
            largest: 0,
            delay: .zero,
            firstRange: 0,
            extraRanges: [],
            sentUpTo: 1,
            now: Self.start + .milliseconds(10)
        )
        #expect(recovery.lossDetectionDeadline(handshakeConfirmed: false) == nil)
        let armed = recovery.lossDetectionDeadline(
            handshakeConfirmed: false,
            unvalidatedProbeSpace: .handshake
        )
        #expect(armed?.event == .probe(.handshake))
        let outcome = recovery.onLossDetectionTimeout(
            handshakeConfirmed: false,
            unvalidatedProbeSpace: .handshake,
            now: armed?.deadline ?? Self.start
        )
        #expect(outcome == [.probe(.handshake, frames: [])])
    }

    @Test("A probe timeout also probes every other space with data in flight (§6.2.4)")
    func probesEverySpaceInFlight() {
        var recovery = QUICLossRecovery()
        for space in [QUICPacketSpace.initial, .handshake] {
            recovery.onPacketSent(
                space: space,
                packetNumber: 0,
                bytes: 1_200,
                ackEliciting: true,
                frames: [.crypto(offset: 0, data: [space == .initial ? 1 : 2])],
                now: Self.start
            )
        }
        let armed = recovery.lossDetectionDeadline(handshakeConfirmed: false)
        let outcome = recovery.onLossDetectionTimeout(
            handshakeConfirmed: false,
            now: armed?.deadline ?? Self.start
        )
        #expect(
            outcome == [
                .probe(.initial, frames: [.crypto(offset: 0, data: [1])]),
                .probe(.handshake, frames: [.crypto(offset: 0, data: [2])])
            ]
        )
    }

    @Test(
        "The 1-RTT probe timeout and RTT adjustment use the peer's max_ack_delay (RFC 9002 §6.2.1)")
    func peerMaxAckDelayIsUsed() {
        var recovery = QUICLossRecovery()
        let before = recovery.ptoDuration(for: .application)
        recovery.adoptPeerMaxAckDelay(.milliseconds(100))
        #expect(recovery.maxAckDelay == .milliseconds(100))
        #expect(recovery.ptoDuration(for: .application) == before + .milliseconds(75))
        #expect(recovery.ptoDuration(for: .handshake) == before - .milliseconds(25))
    }
}
