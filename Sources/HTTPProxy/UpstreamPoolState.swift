//
//  UpstreamPoolState.swift
//  HTTPProxy
//
//  Lock-protected runtime health, in-flight counters, and passive outlier ejection for
//  ``ReverseProxyResponder``. Supports atomic live topology swaps (Traefik-style reactive updates).
//

internal import Synchronization

final class UpstreamPoolState: Sendable {
    private struct Entry: Sendable {
        let upstream: ProxyUpstream
        var inflight: Int = 0
        var consecutiveFailures: Int = 0
        var ejectedUntil: ContinuousClock.Instant?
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

    /// Atomically replaces the active upstream list without dropping in-flight requests.
    func replace(with upstreams: [ProxyUpstream]) {
        mutex.withLock { state in
            state.entries = upstreams.map { Entry(upstream: $0) }
            state.cursor = 0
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
                if let until = state.entries[i].ejectedUntil, now < until {
                    continue
                }
                state.entries[i].ejectedUntil = nil
                healthy.append(i)
            }
            // If every upstream is ejected, fail open and probe them anyway rather than deadlocking.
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
                if state.entries[index].consecutiveFailures >= failureThreshold {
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
