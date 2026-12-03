//
//  RateLimitMiddleware.swift
//  HTTPServer
//
//  A per-client request-rate limiter (RFC 6585 §4 / CWE-770). Each client gets a ``RollingWindow``
//  budget; once the count in the current window exceeds the limit the request is refused with
//  `429 Too Many Requests` and a `Retry-After`, without reaching the responder. Time is an injected
//  ``MonotonicNowProvider`` (monotonic, never the wall clock), so a test pins it with no real waiting.
//
//  Two things here are load-bearing and were previously wrong.
//
//  *Who a client is* is now ``RateLimitIdentity`` — by default the verified transport peer, not the
//  `Host` header. See that type for why the old default was simultaneously a starvation bug for
//  honest clients and a free bypass for a hostile one.
//
//  *How many clients can be tracked* is now a hard bound rather than an aspiration. The old admit
//  path did "if the map is full, drop the idle entries" and then inserted unconditionally; when every
//  entry was live — precisely what a flood produces — nothing was dropped and the map grew without
//  limit (CWE-400). The table is a ``SharedBoundedLRU`` with ``BoundedLRU/Overflow/reject``, so
//  admission and capacity are decided together under one lock, and a client the table has no room for
//  is refused with 429 instead of allocated for. Fail-closed on purpose: allocating on behalf of an
//  unknown identity is the attack, and evicting instead would be worse still — it would let an
//  attacker push a legitimate client out of the table and reset its budget at will.
//
//  *How long the window is* is now repaired too (R5-VAL). A `RollingWindow` of zero — or of a negative
//  duration — reports "rolled over" on every single call, so the budget was zeroed before each request
//  and `count <= limit` was always true: one mistyped `per:` disabled rate limiting outright while the
//  middleware went on reporting itself installed (CWE-1284, and it removes a control that exists for
//  CWE-770). The repair is a *substitution*, not a clamp, and that distinction is the whole point.
//  Every other knob here clamps with `max(1, ·)` because for those the nearest legal value is also the
//  strictest one. A window has the opposite geometry: the nearest legal value above zero is one
//  nanosecond, which is the most permissive window there is and leaves the control just as disabled as
//  before — a clamp that launders the bug instead of fixing it. `HTTPLimits.Bounds` already names this
//  exact case for `acceptResumeRatio` and NaN: when no clamp target preserves the property the field
//  was configured for, substitute the documented default. So a non-positive window becomes
//  ``substitutedInterval``, which is also the floor `retryAfterSeconds` already used, so the window
//  enforced and the `Retry-After` advertised agree. A *positive* window is never touched, however
//  short: a deliberate 100 ms budget is a real configuration, and only the incoherent case is repaired.
//

public import HTTPConcurrency
public import HTTPCore

/// Refuses a client that exceeds `limit` requests per window with `429 Too Many Requests` (RFC 6585).
public struct RateLimitMiddleware: HTTPMiddleware {
    /// One client's GCRA token bucket (16 bytes of state via `AemiRuntime.GCRALimiter`) —
    /// eliminates fixed-window 2× boundary burst amplification and computes exact `Retry-After`.
    private struct Bucket: Sendable {
        var limiter: GCRALimiter
    }

    /// How many of the most-idle budgets an admission sweeps before giving up on making room.
    private static let reclaimScan = 16

    /// The window substituted for a non-positive `per:` interval (R5-VAL).
    public static let substitutedInterval = Duration.seconds(1)

    private let limit: Int
    private let emissionInterval: Duration
    private let burst: Int
    private let defaultRetryAfterSeconds: Int
    private let policyHeader: String?
    private let identity: RateLimitIdentity
    private let now: MonotonicNowProvider
    private let clients: SharedBoundedLRU<String, Bucket>

    /// Creates the limiter: at most `limit` requests `per` window (smooth GCRA via
    /// `AemiRuntime.GCRALimiter`), per ``RateLimitIdentity``.
    public init(
        limit: Int,
        per interval: Duration,
        burst: Int? = nil,
        emitRateLimitHeaders: Bool = false,
        identity: RateLimitIdentity = .peerAddress(),
        maxTrackedClients: Int = 100_000,
        shards: Int = 8,
        now: @escaping MonotonicNowProvider = LiveMonotonicClock.now
    ) {
        let window = interval > .zero ? interval : Self.substitutedInterval
        let effectiveLimit = max(1, limit)
        let effectiveBurst = max(1, burst ?? effectiveLimit)
        self.limit = effectiveLimit
        self.burst = effectiveBurst
        self.emissionInterval = window / effectiveLimit
        let windowSeconds = max(1, Int(window.components.seconds))
        self.defaultRetryAfterSeconds = windowSeconds
        self.policyHeader = emitRateLimitHeaders ? "\(effectiveLimit);w=\(windowSeconds)" : nil
        self.identity = identity
        self.now = now
        self.clients = SharedBoundedLRU(
            capacity: max(1, maxTrackedClients),
            overflow: .reject,
            shards: max(1, shards)
        )
    }

    /// How many clients the table is tracking — by construction never above `maxTrackedClients`.
    var trackedClients: Int {
        clients.totalCount
    }

    /// Admits the request, or refuses it with `429` + `Retry-After` when the client is over budget.
    public func respond(
        to request: HTTPRequest,
        body: RequestBody,
        context: RequestContext,
        next: any HTTPResponder
    ) async -> ServerResponse {
        let outcome = admit(identity.key(for: request, context: context))
        guard outcome.allowed else {
            var head = HTTPResponse(status: .tooManyRequests)
            let retrySecs = Self.ceilSeconds(outcome.retryAfter, fallback: defaultRetryAfterSeconds)
            _ = head.headerFields.setValue(String(retrySecs), for: .retryAfter)
            if let policyHeader {
                _ = head.headerFields.setValue(policyHeader, for: .rateLimitPolicy)
                _ = head.headerFields.setValue(
                    "limit=\(limit), remaining=0, reset=\(retrySecs)", for: .rateLimit
                )
            }
            return ServerResponse(head)
        }
        var response = await next.respond(to: request, body: body, context: context)
        if let policyHeader {
            _ = response.head.headerFields.setValue(policyHeader, for: .rateLimitPolicy)
            _ = response.head.headerFields.setValue(
                "limit=\(limit), remaining=\(outcome.remaining)", for: .rateLimit
            )
        }
        return response
    }

    private struct Outcome {
        let allowed: Bool
        let retryAfter: Duration?
        let remaining: Int
    }

    private func admit(_ client: String) -> Outcome {
        let nowDuration = Duration.nanoseconds(now())
        return clients.withShard(for: client) { budgets in
            spend(for: client, in: &budgets, at: nowDuration)
        }
    }

    private func spend(
        for client: String,
        in budgets: inout BoundedLRU<String, Bucket>,
        at nowDuration: Duration
    ) -> Outcome {
        let existing = budgets.withValue(forKey: client) { bucket -> Outcome in
            if let retryAfter = bucket.limiter.allow(at: nowDuration) {
                return Outcome(allowed: false, retryAfter: retryAfter, remaining: 0)
            }
            let remaining = Self.remainingBudget(bucket.limiter, at: nowDuration, burst: burst)
            return Outcome(allowed: true, retryAfter: nil, remaining: remaining)
        }
        if let existing {
            return existing
        }
        // Reclaim idle buckets whose theoretical arrival time is already in the past.
        budgets.reclaim(scanning: Self.reclaimScan) { _, bucket in
            bucket.limiter.theoreticalArrivalTime <= nowDuration
        }
        var fresh = GCRALimiter(emissionInterval: emissionInterval, burst: burst)
        _ = fresh.allow(at: nowDuration)
        let remaining = Self.remainingBudget(fresh, at: nowDuration, burst: burst)
        guard case .rejected = budgets.insert(Bucket(limiter: fresh), forKey: client) else {
            return Outcome(allowed: true, retryAfter: nil, remaining: remaining)
        }
        return Outcome(allowed: false, retryAfter: nil, remaining: 0)
    }

    private static func remainingBudget(
        _ limiter: GCRALimiter, at now: Duration, burst: Int
    ) -> Int {
        guard limiter.emissionInterval > .zero else {
            return burst
        }
        let ahead = limiter.theoreticalArrivalTime - now
        if ahead <= .zero {
            return burst
        }
        let used = Int(ahead / limiter.emissionInterval)
        return max(0, burst - used)
    }

    private static func ceilSeconds(_ delay: Duration?, fallback: Int) -> Int {
        guard let delay, delay > .zero else {
            return max(1, fallback)
        }
        let (secs, atto) = delay.components
        return max(1, Int(secs) + (atto > 0 ? 1 : 0))
    }
}
