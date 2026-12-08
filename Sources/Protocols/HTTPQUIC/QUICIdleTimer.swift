//
//  QUICIdleTimer.swift
//  HTTPQUIC
//
//  RFC 9000 §10.1: a connection with no activity for the idle timeout is silently discarded. The
//  effective timeout is the smaller of the two endpoints' max_idle_timeout (zero meaning none), and
//  never less than three probe timeouts. Receiving a packet restarts the timer, and so does the
//  first ack-eliciting packet sent after it. A handshake that never finishes gets its own, shorter
//  deadline, so half-open state cannot pile up.
//

/// When a connection's state may be discarded for inactivity.
public struct QUICIdleTimer: Sendable, Equatable {
    /// How long a handshake may take from the first datagram.
    public let handshakeTimeout: Duration
    /// The idle timeout in force: the local one until the peer's is known.
    public private(set) var idleTimeout: Duration
    /// Whether the handshake completed.
    public private(set) var handshakeComplete = false
    private let started: ContinuousClock.Instant
    private var lastActivity: ContinuousClock.Instant
    private var sentAckElicitingSinceActivity = false

    /// Creates the timer of a connection that began at `now`.
    public init(idleTimeout: Duration, handshakeTimeout: Duration, now: ContinuousClock.Instant) {
        self.idleTimeout = idleTimeout
        self.handshakeTimeout = handshakeTimeout
        self.started = now
        self.lastActivity = now
    }

    /// The idle timeout both endpoints agree to: the smaller advertised one, zero meaning none.
    public static func effective(local: Duration, peer: Duration?) -> Duration {
        guard let peer, peer > .zero else {
            return local
        }
        return local > .zero ? min(local, peer) : peer
    }

    /// Records a packet received and processed at `now`, which restarts the timer.
    public mutating func recordActivity(at now: ContinuousClock.Instant) {
        lastActivity = max(lastActivity, now)
        sentAckElicitingSinceActivity = false
    }

    /// Records an ack-eliciting packet sent at `now`; the first since the last receive restarts
    /// the timer, so a connection is not closed just after new activity starts (§10.1).
    public mutating func recordAckElicitingSend(at now: ContinuousClock.Instant) {
        guard !sentAckElicitingSinceActivity else {
            return
        }
        sentAckElicitingSinceActivity = true
        lastActivity = max(lastActivity, now)
    }

    /// Records the handshake completing at `now`, adopting the peer's timeout if it is smaller.
    public mutating func handshakeCompleted(
        peerIdleTimeout: Duration?,
        at now: ContinuousClock.Instant
    ) {
        handshakeComplete = true
        idleTimeout = Self.effective(local: idleTimeout, peer: peerIdleTimeout)
        recordActivity(at: now)
    }

    /// When the connection expires unless something happens first, given the current probe
    /// timeout: the idle period is at least three of them (§10.1).
    public func deadline(probeTimeout: Duration) -> ContinuousClock.Instant {
        let idle = lastActivity + max(idleTimeout, probeTimeout * 3)
        return handshakeComplete ? idle : min(idle, started + handshakeTimeout)
    }

    /// Whether the connection has expired at `now`.
    public func isExpired(at now: ContinuousClock.Instant, probeTimeout: Duration) -> Bool {
        now >= deadline(probeTimeout: probeTimeout)
    }
}
