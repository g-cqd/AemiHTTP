//
//  LoadSheddingMiddleware.swift
//  HTTPServer
//
//  Adaptive overload protection combining a hard in-flight concurrency cap, an optional bounded
//  FIFO waiting queue (bulkhead), and `AemiRuntime.CoDelController` (RFC 8289 Controlled Delay
//  AQM). When requests exceed `maxInflight + maxQueue` — or when sojourn exceeds `targetSojourn`
//  continuously for `interval` — excess requests are shed immediately with `503 Service
//  Unavailable` + `Retry-After` before queues grow unboundedly and collapse latency.
//

public import HTTPConcurrency
public import HTTPCore
internal import Synchronization

/// Sheds excess load with `503 Service Unavailable` using a hard concurrency cap, optional bounded
/// waiting room, and CoDel AQM.
public struct LoadSheddingMiddleware: HTTPMiddleware {
    private struct Waiter: Sendable {
        let id: UInt64
        let continuation: CheckedContinuation<Bool, Never>
    }

    private struct State: Sendable {
        var inflight: Int = 0
        var nextWaiterID: UInt64 = 1
        var waiters: [Waiter] = []
        var codel: CoDelController
        var vegas: VegasConcurrencyController?

        var effectiveLimit: Int {
            vegas?.limit ?? Int.max
        }
    }

    private final class StateBox: Sendable {
        let mutex: Mutex<State>

        init(_ state: State) {
            self.mutex = Mutex(state)
        }

        deinit {
            // Waiters are always resumed before StateBox deallocates.
        }
    }

    private let maxInflight: Int
    private let maxQueue: Int
    private let retryAfterHeader: String
    private let now: MonotonicNowProvider
    private let state: StateBox

    /// Creates adaptive load shedding.
    ///
    /// - Parameters:
    ///   - maxInflight: hard cap on concurrently executing downstream requests.
    ///   - maxQueue: optional bounded waiting room depth before shedding with `503` (default `0`,
    ///     meaning immediate rejection when `maxInflight` is reached). Waiters respect task
    ///     cancellation and release their slot cleanly.
    ///   - targetSojourn: target downstream processing latency before CoDel enters dropping state.
    ///   - interval: sliding window over which sojourn must remain above target to trigger shedding.
    ///   - retryAfterSeconds: value stamped into `Retry-After` on `503` responses.
    ///   - adaptiveConcurrency: optional `VegasConcurrencyController` (Brakmo & Peterson 1995 /
    ///     Breakwater OSDI 2020) dynamically tuning the effective in-flight ceiling inside `1...maxInflight`.
    ///   - now: monotonic clock provider (injectable for tests).
    public init(
        maxInflight: Int = 1_024,
        maxQueue: Int = 0,
        targetSojourn: Duration = .milliseconds(50),
        interval: Duration = .milliseconds(500),
        retryAfterSeconds: Int = 1,
        adaptiveConcurrency: VegasConcurrencyController? = nil,
        now: @escaping MonotonicNowProvider = LiveMonotonicClock.now
    ) {
        self.maxInflight = max(1, maxInflight)
        self.maxQueue = max(0, maxQueue)
        self.retryAfterHeader = String(max(1, retryAfterSeconds))
        self.now = now
        self.state = StateBox(
            State(
                codel: CoDelController(target: targetSojourn, interval: interval),
                vegas: adaptiveConcurrency
            )
        )
    }

    /// Current effective concurrency ceiling (Vegas adaptive limit clamped by `maxInflight`).
    public var currentLimit: Int {
        state.mutex.withLock { min(maxInflight, $0.effectiveLimit) }
    }

    /// Admits the request (immediately or via the bounded waiting room) or sheds it with `503` + `Retry-After`.
    public func respond(
        to request: HTTPRequest,
        body: RequestBody,
        context: RequestContext,
        next: any HTTPResponder
    ) async -> ServerResponse {
        let arrival = now()
        guard await acquireSlot() else {
            return overloaded()
        }
        let response = await next.respond(to: request, body: body, context: context)
        let overloadedDownstream =
            response.head.status == .serviceUnavailable
            || response.head.status == .gatewayTimeout
        releaseSlot(arrival: arrival, didDrop: overloadedDownstream)
        return response
    }

    private func acquireSlot() async -> Bool {
        enum FastResult {
            case admitted
            case shed
            case enqueue(UInt64)
        }
        let fast: FastResult = state.mutex.withLock { state in
            let ceiling = min(maxInflight, state.effectiveLimit)
            if state.codel.isDropping, state.inflight >= max(1, ceiling / 4) {
                return .shed
            }
            if state.inflight < ceiling, state.waiters.isEmpty {
                state.inflight += 1
                return .admitted
            }
            guard maxQueue > 0, state.waiters.count < maxQueue else {
                return .shed
            }
            let id = state.nextWaiterID
            state.nextWaiterID &+= 1
            return .enqueue(id)
        }
        switch fast {
            case .admitted:
                return true
            case .shed:
                return false
            case .enqueue(let waiterID):
                return await withTaskCancellationHandler {
                    await withCheckedContinuation { continuation in
                        enum EnqueueAction {
                            case wait
                            case resume(Bool)
                        }
                        let action: EnqueueAction = state.mutex.withLock { state in
                            if Task.isCancelled {
                                return .resume(false)
                            }
                            let ceiling = min(maxInflight, state.effectiveLimit)
                            if state.inflight < ceiling, state.waiters.isEmpty {
                                state.inflight += 1
                                return .resume(true)
                            }
                            guard state.waiters.count < maxQueue else {
                                return .resume(false)
                            }
                            state.waiters.append(Waiter(id: waiterID, continuation: continuation))
                            return .wait
                        }
                        if case .resume(let ok) = action {
                            continuation.resume(returning: ok)
                        }
                    }
                } onCancel: {
                    let cancelled: CheckedContinuation<Bool, Never>? = state.mutex.withLock {
                        state in
                        guard let idx = state.waiters.firstIndex(where: { $0.id == waiterID })
                        else {
                            return nil
                        }
                        return state.waiters.remove(at: idx).continuation
                    }
                    cancelled?.resume(returning: false)
                }
        }
    }

    private func releaseSlot(arrival: MonotonicNanoseconds, didDrop: Bool) {
        let currentNow = now()
        let elapsed = max(1, currentNow &- arrival)
        let sojourn = Duration.nanoseconds(elapsed)
        let nowDuration = Duration.nanoseconds(currentNow)
        let handoff: CheckedContinuation<Bool, Never>? = state.mutex.withLock { state in
            let currentInflight = state.inflight
            _ = state.codel.shouldDrop(sojourn: sojourn, at: nowDuration)
            _ = state.vegas?
                .recordSample(
                    rtt: sojourn, inFlight: currentInflight, didDrop: didDrop
                )
            let ceiling = min(maxInflight, state.effectiveLimit)
            if !state.waiters.isEmpty, state.inflight <= ceiling {
                // Keep `inflight` constant and transfer the slot directly to the oldest waiter.
                return state.waiters.removeFirst().continuation
            }
            state.inflight -= 1
            return nil
        }
        handoff?.resume(returning: true)
    }

    private func overloaded() -> ServerResponse {
        var head = HTTPResponse(status: .serviceUnavailable)
        _ = head.headerFields.setValue(retryAfterHeader, for: .retryAfter)
        return ServerResponse(head)
    }
}
