internal import Synchronization

//
//  PortableQUICTimers.swift
//  HTTPQUIC
//
//  The three deadlines of a portable QUIC connection, client or server: the delayed ACK
//  (RFC 9000 §13.2.1), loss detection (RFC 9002 §6.2) and the idle timeout (RFC 9000 §10.1).
//

/// A connection's timers, stopped together when it closes.
public final class PortableQUICTimers: Sendable {
    /// Sends a delayed 1-RTT ACK at its deadline.
    public let ack = QUICDeadlineTimer()
    /// Runs loss detection at its deadline.
    public let loss = QUICDeadlineTimer()
    /// Flushes paced stream data at the pacer's next release instant (RFC 9002 §7.7).
    public let pacing = QUICDeadlineTimer()
    /// The task that discards the connection at its idle deadline.
    private let idle = Mutex<Task<Void, Never>?>(nil)

    /// Creates stopped timers.
    public init() {
        // Each timer starts unarmed.
    }

    /// Makes `task` the idle timer, cancelling the one it replaces.
    func replaceIdle(with task: Task<Void, Never>) {
        idle.withLock { running in
            running?.cancel()
            running = task
        }
    }

    /// Stops every timer.
    public func cancelAll() {
        idle.withLock { $0?.cancel() }
        ack.cancel()
        loss.cancel()
        pacing.cancel()
    }

    deinit {
        // A connection dropped without closing leaves no idle task behind; the deadline timers
        // cancel their own sources.
        idle.withLock { $0?.cancel() }
    }
}
