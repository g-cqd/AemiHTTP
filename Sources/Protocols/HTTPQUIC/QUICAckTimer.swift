internal import Dispatch
internal import Synchronization

//
//  QUICAckTimer.swift
//  HTTPQUIC
//
//  One Dispatch timer per connection that sends a delayed ACK at its deadline (RFC 9000 §13.2.1).
//  Re-arming reschedules the same source, so a busy connection costs no allocation per packet, and
//  a deadline already covered by the armed one is not rescheduled at all.
//

/// Fires a connection's delayed-ACK flush at the deadline it was armed for.
public final class QUICAckTimer: Sendable {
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
        let wait = max(.zero, deadline - now)
        let nanoseconds = Int(min(wait / .nanoseconds(1), Double(Int32.max)))
        source.schedule(deadline: .now() + .nanoseconds(nanoseconds), leeway: .milliseconds(1))
    }

    /// Stops the timer for good.
    public func cancel() {
        source.cancel()
    }

    deinit {
        source.cancel()
    }
}
