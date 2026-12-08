internal import Dispatch
internal import Synchronization

//
//  QUICDeadlineTimer.swift
//  HTTPQUIC
//
//  One Dispatch timer for one connection deadline: the delayed ACK (RFC 9000 §13.2.1) or loss
//  detection (RFC 9002 §6.2). Re-arming reschedules the same source, so a busy connection costs no
//  allocation per packet, and a deadline already covered by the armed one is not rescheduled. A
//  timer may fire before a deadline that moved later; its handler re-checks.
//

// SAFETY: the dispatch source is the only state not `Sendable` on every platform (it is on Darwin,
// not in swift-corelibs-libdispatch). It is set once at init; libdispatch makes `schedule`,
// `cancel` and `activate` safe from any thread, `start(_:)` sets its handler once before activating
// it, and the armed deadline is behind a `Mutex`.
/// Runs a connection's handler at the earliest deadline it was armed for.
public final class QUICDeadlineTimer: @unchecked Sendable {
    private let source: any DispatchSourceTimer
    private let armedFor = Mutex<ContinuousClock.Instant?>(nil)

    /// Creates a timer that does nothing until ``start(_:)``.
    public init() {
        source = DispatchSource.makeTimerSource(queue: .global(qos: .userInitiated))
    }

    /// Sets what runs when the timer fires and activates it.
    public func start(_ fire: @escaping @Sendable () -> Void) {
        source.setEventHandler { [weak self] in
            self?.armedFor.withLock { $0 = nil }
            fire()
        }
        source.schedule(deadline: .distantFuture, leeway: .milliseconds(1))
        source.activate()
    }

    /// Makes the timer fire at `deadline` unless it is already armed to fire no later.
    public func arm(at deadline: ContinuousClock.Instant) {
        let now = ContinuousClock.now
        let reschedule = armedFor.withLock { armed -> Bool in
            if let armed, armed > now, armed <= deadline {
                return false
            }
            armed = deadline
            return true
        }
        guard reschedule else {
            return
        }
        let when = Self.dispatchTime(after: deadline - now)
        source.schedule(deadline: when, leeway: .milliseconds(1))
    }

    /// The Dispatch deadline `wait` from now; waits of a day or more never fire.
    static func dispatchTime(after wait: Duration) -> DispatchTime {
        let (seconds, attoseconds) = max(.zero, wait).components
        guard seconds < 86_400 else {
            return .distantFuture
        }
        let nanoseconds = Int(seconds) * 1_000_000_000 + Int(attoseconds / 1_000_000_000)
        return .now() + .nanoseconds(nanoseconds)
    }

    /// Stops the timer for good.
    public func cancel() {
        source.cancel()
    }

    deinit {
        source.cancel()
    }
}
