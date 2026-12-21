//
//  HTTPConnectionPool+Slots.swift
//  HTTPClient
//
//  HTTP/1.1 slots: a request that finds no idle connection and no room under the per-origin ceiling
//  waits, and is handed what the next release frees — the connection itself, or the slot to dial
//  one — so a new request can never take it in between (measured 2026-12-07: with the wake-and-race
//  it replaced, 64 requests in flight opened a new connection for one request in seven).
//

internal import AemiKernel
internal import AemiRuntime
internal import Synchronization

extension HTTPConnectionPool {
    /// Waits for a connection or a dial slot; a granted one is the caller's to use or release.
    func waitForSlot(_ origin: HTTPOrigin, ceiling: Int) async throws -> Grant {
        let waiterID = nextWaiterID(for: origin)
        let grant = await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<Grant, Never>) in
                let wakeNow = shards.withLock(forKey: origin) { shard -> Bool in
                    if isShutDown.load(ordering: .acquiring) || Task.isCancelled {
                        return true
                    }
                    var state = shard.origins[origin, default: OriginState()]
                    if state.leased < ceiling || !state.idle.isEmpty {
                        return true
                    }
                    state.waiters.append(SlotWaiter(id: waiterID, continuation: continuation))
                    shard.origins[origin] = state
                    return false
                }
                if wakeNow {
                    continuation.resume(returning: .retry)
                }
            }
        } onCancel: {
            let cancelled = shards.withLock(forKey: origin) {
                shard -> CheckedContinuation<Grant, Never>? in
                guard var state = shard.origins[origin],
                    let index = state.waiters.firstIndex(where: { $0.id == waiterID })
                else {
                    return nil
                }
                let entry = state.waiters.remove(at: index)
                shard.origins[origin] = state
                return entry.continuation
            }
            cancelled?.resume(returning: .retry)
        }
        if Task.isCancelled || isShutDown.load(ordering: .acquiring) {
            // A grant that raced the cancellation or shutdown is given back, not leaked.
            switch grant {
                case .connection(let connection):
                    await release(connection)
                case .dialSlot:
                    releaseSlot(origin)
                case .retry:
                    break
            }
            try Task.checkCancellation()
            throw HTTPClientError.connectionClosed
        }
        return grant
    }

    func releaseSlot(_ origin: HTTPOrigin) {
        let handover = shards.withLock(forKey: origin) {
            shard -> (CheckedContinuation<Grant, Never>, Grant)? in
            guard var state = shard.origins[origin] else {
                return nil
            }
            return finishRelease(&state, origin: origin, in: &shard)
        }
        if let (waiter, grant) = handover {
            waiter.resume(returning: grant)
        }
    }

    /// Ends a lease that returns no connection to a waiter: the oldest waiter, if any, inherits
    /// the slot to dial with (the count is unchanged), else the slot is freed.
    func finishRelease(
        _ state: inout OriginState,
        origin: HTTPOrigin,
        in shard: inout ShardState
    ) -> (CheckedContinuation<Grant, Never>, Grant)? {
        var handover: (CheckedContinuation<Grant, Never>, Grant)?
        if state.waiters.isEmpty {
            state.leased = max(0, state.leased - 1)
        }
        else {
            handover = (state.waiters.removeFirst().continuation, .dialSlot)
        }
        if state.isEmpty {
            shard.origins.removeValue(forKey: origin)
        }
        else {
            shard.origins[origin] = state
        }
        return handover
    }

    /// How many requests wait on `origin` for an HTTP/1.1 connection or a slot to dial one.
    func waitingRequests(for origin: HTTPOrigin) -> Int {
        shards.withLock(forKey: origin) { $0.origins[origin]?.waiters.count ?? 0 }
    }
}
