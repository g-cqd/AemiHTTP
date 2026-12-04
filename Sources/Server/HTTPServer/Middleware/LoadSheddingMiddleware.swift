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
    ///   - now: monotonic clock provider (injectable for tests).
    public init(
        maxInflight: Int = 1_024,
        maxQueue: Int = 0,
        targetSojourn: Duration = .milliseconds(50),
        interval: Duration = .milliseconds(500),
        retryAfterSeconds: Int = 1,
        now: @escaping MonotonicNowProvider = LiveMonotonicClock.now
    ) {
        self.maxInflight = max(1, maxInflight)
        self.maxQueue = max(0, maxQueue)
        self.retryAfterHeader = String(max(1, retryAfterSeconds))
        self.now = now
        self.state = StateBox(
            State(codel: CoDelController(target: targetSojourn, interval: interval))
        )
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
        defer {
            releaseSlot(arrival: arrival)
        }
        let shouldShed = state.mutex.withLock { state in
            state.codel.isDropping && state.inflight > max(1, maxInflight / 4)
        }
        if shouldShed {
            return overloaded()
        }
        return await next.respond(to: request, body: body, context: context)
    }

    private func acquireSlot() async -> Bool {
        enum FastResult {
            case admitted
            case shed
            case enqueue(UInt64)
        }
        let fast: FastResult = state.mutex.withLock { state in
            if state.inflight < maxInflight, state.waiters.isEmpty {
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
                            if state.inflight < maxInflight, state.waiters.isEmpty {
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

    private func releaseSlot(arrival: MonotonicNanoseconds) {
        let elapsed = now() &- arrival
        let sojourn = Duration.nanoseconds(elapsed)
        let nowDuration = Duration.nanoseconds(now())
        let handoff: CheckedContinuation<Bool, Never>? = state.mutex.withLock { state in
            _ = state.codel.shouldDrop(sojourn: sojourn, at: nowDuration)
            if !state.waiters.isEmpty {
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
