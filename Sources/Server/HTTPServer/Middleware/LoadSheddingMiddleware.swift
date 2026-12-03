//
//  LoadSheddingMiddleware.swift
//  HTTPServer
//
//  Adaptive overload protection combining a hard in-flight concurrency cap with
//  `AemiRuntime.CoDelController` (RFC 8289 Controlled Delay AQM). When request latency exceeds
//  `targetSojourn` continuously for `interval`, new requests are shed immediately with
//  `503 Service Unavailable` + `Retry-After` before queues grow unboundedly and collapse latency.
//

public import HTTPConcurrency
public import HTTPCore
internal import Synchronization

/// Sheds excess load with `503 Service Unavailable` using a hard concurrency cap and CoDel AQM.
public struct LoadSheddingMiddleware: HTTPMiddleware {
    private struct State: Sendable {
        var inflight: Int = 0
        var codel: CoDelController
    }

    private final class StateBox: Sendable {
        let mutex: Mutex<State>

        init(_ state: State) {
            self.mutex = Mutex(state)
        }

        deinit {
            // No teardown beyond ARC.
        }
    }

    private let maxInflight: Int
    private let retryAfterHeader: String
    private let now: MonotonicNowProvider
    private let state: StateBox

    /// Creates adaptive load shedding.
    ///
    /// - Parameters:
    ///   - maxInflight: hard cap on concurrently executing downstream requests.
    ///   - targetSojourn: target downstream processing latency before CoDel enters dropping state.
    ///   - interval: sliding window over which sojourn must remain above target to trigger shedding.
    ///   - retryAfterSeconds: value stamped into `Retry-After` on `503` responses.
    ///   - now: monotonic clock provider (injectable for tests).
    public init(
        maxInflight: Int = 1_024,
        targetSojourn: Duration = .milliseconds(50),
        interval: Duration = .milliseconds(500),
        retryAfterSeconds: Int = 1,
        now: @escaping MonotonicNowProvider = LiveMonotonicClock.now
    ) {
        self.maxInflight = max(1, maxInflight)
        self.retryAfterHeader = String(max(1, retryAfterSeconds))
        self.now = now
        self.state = StateBox(
            State(codel: CoDelController(target: targetSojourn, interval: interval))
        )
    }

    /// Admits the request or sheds it immediately with `503` + `Retry-After`.
    public func respond(
        to request: HTTPRequest,
        body: RequestBody,
        context: RequestContext,
        next: any HTTPResponder
    ) async -> ServerResponse {
        let admitted = state.mutex.withLock { state -> Bool in
            guard state.inflight < maxInflight else {
                return false
            }
            state.inflight += 1
            return true
        }
        guard admitted else {
            return overloaded()
        }
        let start = now()
        defer {
            let elapsed = now() &- start
            let sojourn = Duration.nanoseconds(elapsed)
            let nowDuration = Duration.nanoseconds(now())
            state.mutex.withLock { state in
                state.inflight -= 1
                _ = state.codel.shouldDrop(sojourn: sojourn, at: nowDuration)
            }
        }
        let shouldShed = state.mutex.withLock { state in
            state.codel.isDropping && state.inflight > max(1, maxInflight / 4)
        }
        if shouldShed {
            return overloaded()
        }
        return await next.respond(to: request, body: body, context: context)
    }

    private func overloaded() -> ServerResponse {
        var head = HTTPResponse(status: .serviceUnavailable)
        _ = head.headerFields.setValue(retryAfterHeader, for: .retryAfter)
        return ServerResponse(head)
    }
}
