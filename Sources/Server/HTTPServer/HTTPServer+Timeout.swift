//
//  HTTPServer+Timeout.swift
//  HTTPServer
//
//  The server's ONE deadline watchdog shape, driving sharded ``DeadlineWheel``s.
//
//  Three shapes lived here and in HTTPServer+HTTP3Deadline.swift: `runIdleWatchdog` (the HTTP/1.1
//  connection-wide budget), `runLocalIdleWatchdog` (the HTTP/2 send budget and each streaming relay's
//  producer pull), and `runHTTP3DeadlineWatchdog` (the per-QUIC-stream read budgets). All three
//  duplicated the same two mistakes: they polled at `min(headerReadTimeout, idleTimeout,
//  keepAliveTimeout)` whenever nothing was armed, and — the correctness defect — they could not be
//  woken when an earlier deadline was armed while they slept, so a 15 s budget replacing a 60 s one was
//  enforced 45 s late (RFC 9112 §9.3 / RFC 9114 §4.1; CWE-400).
//
//  ``runDeadlineWatchdog(_:afterLapses:)`` fixes both: it parks with no wakeups at all while the wheel
//  is empty, and the wheel resumes it whenever an arm moves the minimum earlier.
//
//  Connection scaling: when ``HTTPServer/run()`` is active, connections register their handle directly
//  in one of the server's sharded ``HTTPServer/deadlineWheels`` (driven by a fixed set of background
//  watchdogs) instead of allocating a per-connection `DeadlineWheel` + watchdog task + nested
//  `parkWatchdog` task group (~4 tasks per idle socket). On lapse, the shared watchdog cancels the
//  connection synchronously (`connection.cancel()`) — or, for unleased in-memory test connections whose
//  `cancel()` is a no-op, cancels the serve task via the fallback path. Direct ``HTTPServer/serve(_:)``
//  calls without ``run()`` fall back to the self-contained per-connection watchdog.
//

internal import AemiKernel
internal import HTTPConcurrency
internal import HTTPTransport
internal import Synchronization

extension HTTPServer {
    /// Serves one connection with idle/Slowloris deadline enforcement.
    ///
    /// When ``run()`` is driving the server's shared ``deadlineWheels`` AND `connection` is a real
    /// transport connection (not an ``UnleasedTransportConnection`` in-memory fake whose `cancel()`
    /// is a no-op), this registers a single handle in `deadlineWheels[shard]` and runs `body` inline
    /// with **zero** extra tasks or task groups: on lapse, the shared wheel invokes
    /// `connection.cancel()`, closing the socket synchronously and unblocking any parked receive/send.
    ///
    /// Otherwise (direct `serve(_:)` without `run()`, or an in-memory fake connection that relies on
    /// child-task cancellation to unblock an `AsyncGate`), it uses a single Task wrapper over the
    /// shared wheel or falls back to a self-contained per-connection watchdog.
    func withIdleWatchdog(
        _ connection: any TransportConnection,
        _ body: @escaping @Sendable (IdleDeadline) async -> Void
    ) async {
        if sharedWatchdogsActive.load(ordering: .acquiring) {
            let shard = Int(connection.id.rawValue & UInt64(deadlineWheels.count - 1))
            let wheel = deadlineWheels[shard]
            if connection is any UnleasedTransportConnection {
                let serveTask = Lock<Task<Void, Never>?>(nil)
                let lapsed = Atomic<Bool>(false)
                let deadline = IdleDeadline(in: wheel, escalation: .keepWatching) {
                    lapsed.store(true, ordering: .releasing)
                    connection.cancel()
                    serveTask.withLock(\.self)?.cancel()
                }
                defer { deadline.release() }
                let task = taskProvider.task {
                    await body(deadline)
                }
                let alreadyLapsed = serveTask.withLock { slot -> Bool in
                    slot = task
                    return lapsed.load(ordering: .acquiring)
                }
                if alreadyLapsed {
                    task.cancel()
                }
                await withTaskCancellationHandler {
                    await task.value
                } onCancel: {
                    task.cancel()
                }
                return
            }
            let deadline = IdleDeadline(in: wheel, escalation: .keepWatching) {
                connection.cancel()
            }
            defer { deadline.release() }
            await body(deadline)
            return
        }

        let wheel = DeadlineWheel()
        let deadline = IdleDeadline(in: wheel, escalation: .stopWatching)
        await withTaskGroup(of: Void.self) { group in
            group.addTask { await body(deadline) }
            group.addTask { [self] in await runDeadlineWatchdog(wheel) }
            await group.next()
            group.cancelAll()
        }
    }

    /// Fires the deadlines of `wheel` as they lapse.
    ///
    /// Returns when a lapse asks it to stop, or when the task is cancelled.
    ///
    /// Sleeps to the wheel's earliest armed instant, racing that sleep against the wheel's own wake
    /// signal so an arm that moves the minimum earlier is enforced at the *new* instant. With nothing
    /// armed it parks on the same signal and consumes nothing — no polling nap, which is what the
    /// three watchdogs this replaced did between reads.
    ///
    /// `afterLapses` is the seam for escalation that must `await` (HTTP/3 retires a lapsed stream
    /// through its connection engine). It runs only on turns that actually fired, so a wake for a
    /// target the serve loop disarmed mid-sleep costs nothing.
    func runDeadlineWatchdog(
        _ wheel: DeadlineWheel,
        afterLapses: (@Sendable () async -> Void)? = nil
    ) async {
        while !Task.isCancelled {
            let next = wheel.earliest
            guard let next, deadlineNow >= next else {
                await parkWatchdog(until: next, on: wheel)
                continue
            }
            let firing = wheel.fireLapsed(at: deadlineNow)
            if !firing.isEmpty {
                await afterLapses?()
            }
            if firing.action == .stopWatching {
                return
            }
        }
    }

    /// Suspends until `next` arrives or something earlier is armed.
    ///
    /// The two-child group is the cost of racing a generic `Clock`'s `sleep` — which has no callback
    /// form — against the wheel's wake signal. With sharded wheels, this cost is amortized across
    /// thousands of connections sharing one shard rather than paid per connection.
    private func parkWatchdog(until next: Duration?, on wheel: DeadlineWheel) async {
        guard let next else {
            await wheel.waitForArm(earlierThan: nil)
            return
        }
        await withTaskGroup(of: Void.self) { group in
            group.addTask { [self] in
                try? await clock.sleep(until: deadlineInstant(for: next), tolerance: nil)
            }
            group.addTask { await wheel.waitForArm(earlierThan: next) }
            await group.next()
            group.cancelAll()
        }
    }
}
