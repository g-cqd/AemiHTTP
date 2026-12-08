import HTTPQUIC
import Testing

@Suite("QUIC idle timeout and handshake deadline (RFC 9000 §10.1)")
struct QUICIdleTimerTests {
    private static let start = ContinuousClock.now

    private static func timer(idleTimeout: Duration = .seconds(30)) -> QUICIdleTimer {
        QUICIdleTimer(idleTimeout: idleTimeout, handshakeTimeout: .seconds(10), now: start)
    }

    /// A timer whose handshake completed at `start`.
    private static func established(idleTimeout: Duration = .seconds(30)) -> QUICIdleTimer {
        var timer = timer(idleTimeout: idleTimeout)
        timer.handshakeCompleted(peerIdleTimeout: nil, at: start)
        return timer
    }

    @Test("A handshake that does not finish expires at the handshake deadline")
    func unfinishedHandshakeExpires() {
        var timer = Self.timer()
        timer.recordActivity(at: Self.start + .seconds(9))
        #expect(timer.deadline(probeTimeout: .zero) == Self.start + .seconds(10))
    }

    @Test("A finished connection expires after the idle timeout without activity")
    func idleConnectionExpires() {
        var timer = Self.timer()
        timer.handshakeCompleted(peerIdleTimeout: nil, at: Self.start + .seconds(1))
        #expect(timer.deadline(probeTimeout: .zero) == Self.start + .seconds(31))
    }

    @Test("Activity pushes the deadline back")
    func activityRestartsTheTimer() {
        var timer = Self.established()
        timer.recordActivity(at: Self.start + .seconds(25))
        #expect(timer.deadline(probeTimeout: .zero) == Self.start + .seconds(55))
    }

    @Test("The effective timeout is the smaller advertised one; zero means none (§10.1)")
    func effectiveTimeout() {
        #expect(QUICIdleTimer.effective(local: .seconds(30), peer: .seconds(5)) == .seconds(5))
        #expect(QUICIdleTimer.effective(local: .seconds(30), peer: .seconds(60)) == .seconds(30))
        #expect(QUICIdleTimer.effective(local: .seconds(30), peer: .zero) == .seconds(30))
        #expect(QUICIdleTimer.effective(local: .seconds(30), peer: nil) == .seconds(30))
        var timer = Self.timer()
        timer.handshakeCompleted(peerIdleTimeout: .seconds(5), at: Self.start)
        #expect(timer.isExpired(at: Self.start + .seconds(5), probeTimeout: .zero))
    }

    @Test("The idle timeout is at least three probe timeouts (RFC 9000 §10.1)")
    func floorOfThreeProbeTimeouts() {
        let timer = Self.established(idleTimeout: .seconds(1))
        #expect(timer.deadline(probeTimeout: .milliseconds(100)) == Self.start + .seconds(1))
        #expect(timer.deadline(probeTimeout: .seconds(2)) == Self.start + .seconds(6))
    }

    @Test("The first ack-eliciting send after a receive restarts the timer; later sends do not")
    func sendRestartsOncePerReceive() {
        var timer = Self.established()
        timer.recordAckElicitingSend(at: Self.start + .seconds(10))
        timer.recordAckElicitingSend(at: Self.start + .seconds(20))
        #expect(timer.deadline(probeTimeout: .zero) == Self.start + .seconds(40))
        timer.recordActivity(at: Self.start + .seconds(25))
        timer.recordAckElicitingSend(at: Self.start + .seconds(28))
        #expect(timer.deadline(probeTimeout: .zero) == Self.start + .seconds(58))
    }
}
