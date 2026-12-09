//
//  UpstreamPoolState.swift
//  HTTPProxy
//
//  Lock-protected runtime health, in-flight counters, passive outlier ejection, and active
//  health-probe status for ``ReverseProxyResponder``. Supports atomic live topology swaps
//  (Traefik-style reactive updates).
//

internal import Synchronization

final class UpstreamPoolState: Sendable {
    private struct Entry: Sendable {
        let upstream: ProxyUpstream
        var inflight: Int = 0
        var consecutiveFailures: Int = 0
        var ejectedUntil: ContinuousClock.Instant?
        var activeUnhealthy: Bool = false
    }

    private struct State: Sendable {
        var entries: [Entry]
        var cursor: Int = 0
        var rng: UInt64 = 0x9e37_79b9_7f4a_7c15
    }

    private let failureThreshold: Int
    private let ejectionDuration: Duration
    private let mutex: Mutex<State>

    init(
        upstreams: [ProxyUpstream],
        failureThreshold: Int = 3,
        ejectionDuration: Duration = .seconds(15)
    ) {
        self.failureThreshold = max(1, failureThreshold)
        self.ejectionDuration = ejectionDuration
        self.mutex = Mutex(State(entries: upstreams.map { Entry(upstream: $0) }))
    }

    deinit {
        // No teardown beyond ARC.
    }

    /// Snapshot of all configured upstreams (used by active background health probing).
    func allUpstreams() -> [ProxyUpstream] {
        mutex.withLock { state in
            state.entries.map(\.upstream)
        }
    }

    /// Read-only diagnostic snapshot of every upstream's live load and circuit-breaker state.
    func snapshots() -> [UpstreamHealthSnapshot] {
        let now = ContinuousClock.now
        return mutex.withLock { state in
            state.entries.map { entry in
                UpstreamHealthSnapshot(
                    url: "\(entry.upstream.scheme)://\(entry.upstream.authority)",
                    inflight: entry.inflight,
                    consecutiveFailures: entry.consecutiveFailures,
                    activeUnhealthy: entry.activeUnhealthy,
                    ejected: entry.ejectedUntil.map { now < $0 } ?? false
                )
            }
        }
    }

    /// Atomically replaces the active upstream list without dropping in-flight requests.
    func replace(with upstreams: [ProxyUpstream]) {
        mutex.withLock { state in
            state.entries = upstreams.map { Entry(upstream: $0) }
            state.cursor = 0
        }
    }

    /// Updates active health-probe state for `upstream`.
    ///
    /// Passing `healthy == true` also clears any passive outlier ejection so a recovered backend
    /// returns to rotation immediately.
    func markActiveHealth(_ upstream: ProxyUpstream, healthy: Bool) {
        mutex.withLock { state in
            guard let index = state.entries.firstIndex(where: { $0.upstream == upstream }) else {
                return
            }
            state.entries[index].activeUnhealthy = !healthy
            if healthy {
                state.entries[index].consecutiveFailures = 0
                state.entries[index].ejectedUntil = nil
            }
        }
    }

    /// Acquires one healthy upstream according to `policy`, incrementing its in-flight counter.
    func acquire(policy: LoadBalancerPolicy) -> ProxyUpstream? {
        let now = ContinuousClock.now
        return mutex.withLock { state -> ProxyUpstream? in
            guard !state.entries.isEmpty else {
                return nil
            }
            var healthy: [Int] = []
            healthy.reserveCapacity(state.entries.count)
            for i in state.entries.indices {
                if state.entries[i].activeUnhealthy {
                    continue
                }
                if let until = state.entries[i].ejectedUntil, now < until {
                    continue
                }
                state.entries[i].ejectedUntil = nil
                healthy.append(i)
            }
            // If every upstream is unhealthy/ejected, fail open and probe anyway rather than deadlocking.
            let candidates = healthy.isEmpty ? Array(state.entries.indices) : healthy
            let chosen: Int
            if candidates.count == 1 {
                chosen = candidates[0]
            }
            else {
                switch policy {
                    case .roundRobin:
                        chosen = candidates[state.cursor % candidates.count]
                        state.cursor &+= 1
                    case .powerOfTwoChoices:
                        let a = candidates[Int(nextRandom(&state.rng) % UInt64(candidates.count))]
                        var b = candidates[Int(nextRandom(&state.rng) % UInt64(candidates.count))]
                        if b == a {
                            let nextPos = (candidates.firstIndex(of: a) ?? 0) + 1
                            b = candidates[nextPos % candidates.count]
                        }
                        chosen =
                            state.entries[a].inflight <= state.entries[b].inflight ? a : b
                }
            }
            state.entries[chosen].inflight += 1
            return state.entries[chosen].upstream
        }
    }

    /// Releases an in-flight lease and updates passive health (ejecting after `failureThreshold`
    /// consecutive transport / 5xx failures).
    func release(_ upstream: ProxyUpstream, failed: Bool) {
        let now = ContinuousClock.now
        mutex.withLock { state in
            guard let index = state.entries.firstIndex(where: { $0.upstream == upstream }) else {
                return
            }
            state.entries[index].inflight = max(0, state.entries[index].inflight - 1)
            if failed {
                state.entries[index].consecutiveFailures += 1
                // Panic threshold (G7): never eject the sole upstream (or the last non-ejected
                // healthy one), so a transient burst never creates a site-wide 15 s 502 blackout.
                let otherHealthy = state.entries.indices.contains { idx in
                    idx != index
                        && !state.entries[idx].activeUnhealthy
                        && (state.entries[idx].ejectedUntil.map { now >= $0 } ?? true)
                }
                if otherHealthy, state.entries[index].consecutiveFailures >= failureThreshold {
                    state.entries[index].ejectedUntil = now.advanced(by: ejectionDuration)
                    state.entries[index].consecutiveFailures = 0
                }
            }
            else {
                state.entries[index].consecutiveFailures = 0
                state.entries[index].ejectedUntil = nil
            }
        }
    }

    private func nextRandom(_ state: inout UInt64) -> UInt64 {
        state ^= state << 13
        state ^= state >> 7
        state ^= state << 17
        return state
    }
}
