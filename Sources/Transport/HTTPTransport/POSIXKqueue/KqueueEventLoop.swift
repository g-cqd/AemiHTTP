//
//  KqueueEventLoop.swift
//  HTTPTransport
//
//  A hand-rolled kqueue event loop that is ALSO a `TaskExecutor` (audit R4 — tail-latency variance /
//  p50 parity). One dedicated thread runs a real run loop that interleaves I/O readiness and task
//  execution: each turn it `kevent`-waits for socket readiness, runs the ready read/write handlers,
//  then drains the executor's task queue — all on the same thread. Pinning a connection's serve task
//  to this loop (via `withTaskExecutorPreference`) therefore runs read → parse → route → respond →
//  write **inline on the loop thread**, with no hop to the global cooperative pool. That hop is what
//  cost the event-driven backbones their median vs the blocking swiftSystem backbone (which the kernel
//  wakes directly on its read thread); removing it is how kqueue reaches swiftSystem's p50 while
//  keeping a bounded thread count (so the p99/p99.9 tail stays tight). N loops (one per core) shard the
//  work — see ``KqueueEventLoopGroup``.
//
//  Cross-thread wakeups use an `EVFILT_USER` user event: enqueuing a job (or a close/stop) from another
//  thread triggers it so the blocked `kevent` returns at once. An idle loop blocks until then, with no
//  timeout: a periodic poll cost every process 20 wakeups a second per loop for as long as it lived.
//
//  Standards: kqueue()/kevent()/EVFILT_USER are the BSD/Darwin readiness primitives (Darwin manuals,
//  not POSIX); the descriptors they watch are POSIX.1-2017 TCP (RFC 9293) sockets.
//

internal import Darwin
internal import Dispatch
internal import Synchronization

/// A readiness multiplexer over `kqueue`/`kevent` that doubles as a `TaskExecutor` so work pinned to it
/// runs inline on the loop thread (audit R4).
final class KqueueEventLoop: Sendable, TaskExecutor, WritableReadiness {
    /// Disambiguates the Darwin `kevent` *struct* from the `kevent()` *function* (same C name).
    typealias KEvent = kevent

    let kq: Int32
    /// Number of worker threads polling ``kq`` concurrently (`1` = classic single-threaded loop;
    /// `> 1` = shared-kqueue work-stealing pool eliminating per-thread connection pinning under load).
    let workerCount: Int
    /// One dedicated serial queue per worker thread; each submits one long-lived ``runLoop()`` block.
    /// `.userInitiated` so workers are scheduled promptly under CPU contention.
    private let threads: [DispatchQueue]
    let registry = Mutex<Registry>(Registry())
    /// Work submitted from off-loop (executor jobs + control closures), drained each turn on the loop
    /// thread.
    ///
    /// Separate from `registry` so enqueuing never contends with readiness bookkeeping.
    let inbox = Mutex<Inbox>(Inbox())
    /// Control closures queued but not yet run — the lock-free mirror behind ``queuedControlWork``.
    let controlBacklog = Atomic<Int>(0)
    /// How many times `kevent` has returned; an idle loop adds none.
    let turns = ReactorTurns()

    /// The `EVFILT_USER` identity used purely as a cross-thread wakeup (never a real fd).
    static let wakeIdent = UInt(0xFFFF_FFF0)

    struct Registry {
        /// Every waiter parked on a descriptor, per direction — a *list*, not one slot.
        ///
        /// A single slot meant the second waiter on a descriptor silently overwrote the first, whose
        /// continuation was then resumed by nothing: not by readiness, which had forgotten it, and not
        /// by ``closeDescriptor(_:)``, which also took only one. Waking all of them is sound because
        /// readiness is level information — each waiter retries its syscall and re-parks on `EAGAIN`.
        ///
        /// Identified rather than anonymous so a refused registration unwinds *its own* waiter; the
        /// closures are not comparable, and removing "the last one" would race a concurrent park.
        var readHandlers: [Int32: [Waiter]] = [:]
        var writeHandlers: [Int32: [Waiter]] = [:]
        var nextWaiterID: UInt64 = 0
        var isRunning = true

        /// Registers `handler` for `fd` in `direction`, returning its removal id.
        mutating func park(
            _ handler: @escaping @Sendable () -> Void,
            fd: Int32,
            direction: WritableKeyPath<Self, [Int32: [Waiter]]>
        ) -> UInt64 {
            nextWaiterID += 1
            let id = nextWaiterID
            self[keyPath: direction][fd, default: []].append(Waiter(id: id, handler: handler))
            return id
        }

        /// Removes the waiter `id` parked on `fd`, if it is still there; whether it was.
        @discardableResult
        mutating func unpark(
            id: UInt64,
            fd: Int32,
            direction: WritableKeyPath<Self, [Int32: [Waiter]]>
        ) -> Bool {
            let before = self[keyPath: direction][fd]?.count ?? 0
            self[keyPath: direction][fd]?.removeAll { $0.id == id }
            let removed = (self[keyPath: direction][fd]?.count ?? 0) < before
            if self[keyPath: direction][fd]?.isEmpty == true {
                self[keyPath: direction].removeValue(forKey: fd)
            }
            return removed
        }
    }

    /// One parked readiness waiter, identified so it can be removed without comparing closures.
    struct Waiter {
        let id: UInt64
        let handler: @Sendable () -> Void
    }

    /// A deferred one-shot registration — the `Sendable` half of a `kevent` change (the struct itself
    /// carries a `udata` pointer), materialized on the loop thread when it is submitted.
    struct PendingRegistration: Sendable {
        let fd: Int32
        let filter: Int16
    }

    struct Inbox {
        /// Continuations of tasks pinned to this loop, run on a loop worker thread (no-hop hot path).
        var jobs: [UnownedJob] = []
        /// Head index into ``jobs`` for O(1) slice pops in multi-worker mode.
        var jobHead = 0
        /// Out-of-band control work (close/cancel) serialized against readiness dispatch.
        var control: [@Sendable () -> Void] = []
        /// Registrations made while workers are running, submitted on the next `kevent` changelist.
        var registrations: [PendingRegistration] = []
        var readyWaiters: [Waiter] = []
        /// Number of workers currently running handlers/jobs (not parked in `kevent`).
        var activeWorkers = 0
        /// Number of workers currently parked in a blocking `kevent`.
        var parkedWorkers = 0
        /// Number of workers that have not yet exited ``runLoop()``.
        var remainingWorkers = 0
        /// True once the last worker has run its final teardown drain and exited.
        var exited = false

        var pendingJobCount: Int { jobs.count - jobHead }
        var isEmpty: Bool { jobHead == jobs.count && control.isEmpty }
    }

    init(workers: Int = 1) throws {
        // Fail loud on syscall failure (fd exhaustion — EMFILE/ENFILE): a `-1` kq would make every
        // `kevent` silently no-op, leaving the server accepting connections it never serves. Surfaced as a
        // `TransportError` so `start()` (already `throws`) reports it instead of going silently dark.
        let fd = kqueue()
        guard fd >= 0 else {
            throw TransportError.ioFailed("kqueue failed (errno \(errno))")
        }
        kq = fd
        let count = max(1, workers)
        workerCount = count
        threads = (0 ..< count)
            .map { idx in
                DispatchQueue(label: "http.transport.kqueue.loop.\(idx)", qos: .userInitiated)
            }
    }

    deinit {
        // The kqueue lives as long as the loop object, not the loop thread: a registration racing the loop's exit
        // must find a valid kqueue (one that is never polled again), never a descriptor number reused since.
        close(kq)
    }

    /// Starts the run loop on its dedicated thread(s) (one long-running block per worker).
    func start() {
        inbox.withLock { $0.remainingWorkers = workerCount }
        if workerCount == 1 {
            registerWakeup()
        }
        for queue in threads {
            queue.async { [self] in
                runLoop()
            }
        }
    }

    /// Stops the loop; the wakeup makes every blocked `kevent` return and exit this turn.
    func stop() {
        registry.withLock { $0.isRunning = false }
        if workerCount == 1 {
            triggerWakeup()
        }
        else {
            triggerStopWakeups()
        }
    }

    // MARK: - TaskExecutor

    /// Enqueues a pinned task's job to run on the loop thread next turn, waking the loop only when the
    /// enqueue came from off-loop (an on-loop resume is drained by the current turn — no wakeup needed).
    ///
    /// When the loop thread has already exited (`inbox.exited == true`), **never** call
    /// `unowned.runSynchronously(...)` inline on the caller's thread: `enqueue` is often invoked from
    /// inside `swift_task_cancelImpl` while the Swift concurrency runtime holds the task's internal
    /// status `os_unfair_lock`, so running the job re-entrantly on the same thread triggers an
    /// `_os_unfair_lock_unowned_abort` crash (issue #3). Dispatch asynchronously onto the loop's
    /// serial queue instead so the runtime finishes unlocking before the job executes.
    func enqueue(_ job: consuming ExecutorJob) {
        let unowned = UnownedJob(job)
        let (shouldWake, exited) = inbox.withLock { inbox -> (Bool, Bool) in
            guard !inbox.exited else {
                return (false, true)
            }
            inbox.jobs.append(unowned)
            if workerCount == 1 {
                return (inbox.activeWorkers == 0, false)
            }
            let needHelper =
                inbox.parkedWorkers > 0
                && (inbox.activeWorkers == 0 || inbox.pendingJobCount > inbox.activeWorkers)
            return (needHelper, false)
        }
        if exited {
            threads[0]
                .async { [self] in
                    unsafe unowned.runSynchronously(on: asUnownedTaskExecutor())
                }
        }
        else if shouldWake {
            triggerWakeup()
        }
    }

    // MARK: - Readiness registration

    /// Registers one-shot interest in `fd` becoming readable; `handler` runs once when it does.
    ///
    /// Returns `false` — with `handler` dropped, not retained — when the kernel refuses the
    /// registration (`EBADF`: `fd` was already closed by a concurrent ``closeDescriptor(_:)``, e.g. a
    /// cancelled receive that raced this park). The caller must then fail its parked waiter itself:
    /// parking behind a registration that can never fire would leak the continuation, and probing the
    /// fd instead could touch a descriptor *number* the kernel has since reused.
    @discardableResult
    func waitReadable(_ fd: Int32, _ handler: @escaping @Sendable () -> Void) -> Bool {
        wait(fd, handler, direction: \.readHandlers, filter: EVFILT_READ)
    }

    /// Registers one-shot interest in `fd` becoming writable; `handler` runs once when it does.
    ///
    /// Returns `false` with `handler` dropped when the registration is refused — see
    /// ``waitReadable(_:_:)``.
    @discardableResult
    func waitWritable(_ fd: Int32, _ handler: @escaping @Sendable () -> Void) -> Bool {
        wait(fd, handler, direction: \.writeHandlers, filter: EVFILT_WRITE)
    }

    /// Parks `handler` on `fd` in `direction` and registers `filter`; false, with the waiter removed, when
    /// nothing will deliver the event: the kernel refused the registration, or the loop has exited (see
    /// `Inbox.exited`) and no close took the waiter first.
    private func wait(
        _ fd: Int32,
        _ handler: @escaping @Sendable () -> Void,
        direction: WritableKeyPath<Registry, [Int32: [Waiter]]>,
        filter: Int32
    ) -> Bool {
        let id = registry.withLock { $0.park(handler, fd: fd, direction: direction) }
        guard !inbox.withLock(\.exited), register(fd: fd, filter: filter) else {
            _ = registry.withLock { $0.unpark(id: id, fd: fd, direction: direction) }
            return false
        }
        if inbox.withLock(\.exited),
            registry.withLock({ $0.unpark(id: id, fd: fd, direction: direction) })
        {
            return false
        }
        return true
    }

    /// Drops any pending interest in `fd` and closes it **on the loop thread**, so a close never races an
    /// in-flight handler and the fd number cannot be reused under one.
    func closeDescriptor(_ fd: Int32) {
        enqueueClose(fd, then: nil)
    }

    /// Closes `fd` on the loop thread and runs `completion` there, strictly after `close(2)` returned.
    ///
    /// The ordering is the whole point, and it is what lets a caller make an asynchronous close
    /// *synchronous*: a listener's `shutdown()` suspends on a continuation this completion resumes, so
    /// it cannot return while the listening descriptor is still open. Without it `shutdown()` merely
    /// enqueued the close and returned, and an immediate rebind of the same port raced it — `bind(2)`
    /// answering `EADDRINUSE` (errno 48 on Darwin, 98 on Linux; POSIX.1-2017 gives the listening socket
    /// the address until it is closed), i.e. a server that stops and restarts could fail to come back.
    ///
    /// `completion` runs on the loop thread, after the parked waiters are resumed, so an assertion made
    /// inside it observes a state in which the descriptor is provably gone.
    func closeDescriptor(_ fd: Int32, then completion: @escaping @Sendable () -> Void) {
        enqueueClose(fd, then: completion)
    }

    /// How much control work (closes, cancels) is queued for the loop thread but not yet run.
    ///
    /// The seam that makes the synchronous-close contract machine-checkable: a test can park the loop
    /// thread, watch a caller's close land in the queue, and assert that the caller is *still suspended*
    /// at that point. Without it "shutdown waited" and "shutdown got lucky" are indistinguishable from
    /// outside, which is how the asynchronous close survived a green matrix.
    ///
    /// An `Atomic` mirror of `inbox.control.count` rather than a read of it, because this is meant to be
    /// polled in a tight loop: polling the `Mutex` instead starved the very enqueue the poller was
    /// waiting for, and the parked-loop test converged only when nothing else contended the CPU.
    var queuedControlWork: Int {
        controlBacklog.load(ordering: .acquiring)
    }

    private func enqueueClose(_ fd: Int32, then completion: (@Sendable () -> Void)?) {
        let work: @Sendable () -> Void = { [self] in
            let parked = registry.withLock {
                ($0.readHandlers.removeValue(forKey: fd) ?? [])
                    + ($0.writeHandlers.removeValue(forKey: fd) ?? [])
            }
            close(fd)
            // Resume any waiter parked on this fd so a cancelled (or otherwise closed) receive/send
            // does not leak its continuation: invoked after `close`, the handler's read/write hits
            // EBADF and resumes with an error instead of hanging (the cancel-deadlock the
            // backbone-conformance suite guards).
            for waiter in parked {
                waiter.handler()
            }
            completion?()
        }
        let (shouldWake, exited) = inbox.withLock { inbox -> (Bool, Bool) in
            guard !inbox.exited else {
                return (false, true)
            }
            controlBacklog.add(1, ordering: .releasing)
            inbox.control.append(work)
            let wake = workerCount == 1 ? (inbox.activeWorkers == 0) : (inbox.parkedWorkers > 0)
            return (wake, false)
        }
        if exited {
            // No loop thread any more, so no in-flight handler to serialize against: close here.
            work()
        }
        else if shouldWake {
            triggerWakeup()
        }
    }
}
