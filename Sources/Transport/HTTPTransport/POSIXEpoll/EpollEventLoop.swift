//
//  EpollEventLoop.swift
//  HTTPTransport
//
//  The Linux mirror of ``KqueueEventLoop`` (audit R4): a hand-rolled `epoll(7)` run loop that is ALSO a
//  `TaskExecutor`. One dedicated thread interleaves I/O readiness and task execution — each turn it
//  `epoll_wait`s, runs the ready read/write handlers, then drains the executor's task queue, all on the
//  same thread. Pinning a connection's serve task to this loop runs read → parse → respond → write
//  inline on the loop thread, with no hop to the cooperative pool (the median-latency win). N loops
//  (one per core) shard the work — see ``POSIXEpollTransport``.
//
//  Cross-thread wakeups use an `eventfd` (epoll's analogue of kqueue `EVFILT_USER`): enqueuing a job (or
//  a close/stop) from another thread writes the eventfd, whose `EPOLLIN` returns the blocked `epoll_wait`
//  at once instead of waiting out the idle timeout.
//
//  Unlike kqueue (independent per-filter registrations), epoll keeps ONE registration per fd carrying a
//  combined mask, so this tracks both handlers per fd and recomputes the mask on each (re-)arm;
//  `EPOLLONESHOT` gives the one-shot semantics `EV_ONESHOT` gives on kqueue.
//
//  Gated `#if canImport(Glibc)` (compiles to nothing off Linux); epoll symbols come from the `CEpoll`
//  shim. Verified on Linux for the pre-R4 loop; the R4 run-loop rewrite needs a Linux CI pass (the macOS
//  test suite exercises only the kqueue twin). See docs/audit/2026-06-27-linux-readiness-audit.md
//  and 2026-06-28-tail-latency-variance-audit.md.
//
//  Standards: epoll_create1()/epoll_ctl()/epoll_wait()/eventfd() are Linux primitives; the descriptors
//  they watch are POSIX.1-2017 TCP (RFC 9293) sockets.
//

#if canImport(Glibc)

    internal import CEpoll
    internal import Dispatch
    internal import Glibc
    internal import Synchronization

    /// An `epoll(7)` readiness multiplexer that doubles as a `TaskExecutor` so work pinned to it runs
    /// inline on the loop thread (audit R4) — the Linux mirror of ``KqueueEventLoop``.
    final class EpollEventLoop: Sendable, TaskExecutor {
        private let epfd: Int32
        /// An `eventfd` registered for `EPOLLIN`, written to wake a blocked `epoll_wait` from off-loop.
        private let wakeFD: Int32
        /// Owns the single loop thread: ``start()`` submits one block that runs ``runLoop()`` for the
        /// loop's lifetime. `.userInitiated` so the thread is scheduled promptly under CPU contention.
        private let thread = DispatchQueue(label: "http.transport.epoll.loop", qos: .userInitiated)
        private let registry = Mutex<Registry>(Registry())
        /// Work submitted from off-loop (executor jobs + control closures), drained each turn on the loop.
        private let inbox = Mutex<Inbox>(Inbox())
        /// Control closures queued but not yet run — the lock-free mirror behind ``queuedControlWork``.
        private let controlBacklog = Atomic<Int>(0)
        /// How many times `epoll_wait` has returned: the observable cost of the loop when nothing happens.
        private let turnCount = Atomic<UInt64>(0)

        private struct Registry {
            /// Every waiter parked on a descriptor, per direction — a *list*, not one slot.
            ///
            /// Mirrors ``KqueueEventLoop``, whose `Registry` records why: a single slot let the second
            /// waiter on a descriptor silently overwrite the first, whose continuation was then
            /// resumed by nothing.
            var readHandlers: [Int32: [Waiter]] = [:]
            var writeHandlers: [Int32: [Waiter]] = [:]
            var nextWaiterID: UInt64 = 0
            /// fds currently in the epoll set (so the next `arm` chooses `EPOLL_CTL_MOD` vs `_ADD`).
            var registered: Set<Int32> = []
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
        private struct Waiter {
            let id: UInt64
            let handler: @Sendable () -> Void
        }

        private struct Inbox {
            /// Continuations of tasks pinned to this loop, run on the loop thread (the no-hop hot path).
            var jobs: [UnownedJob] = []
            /// Out-of-band control work (close/cancel) serialized against the readiness handlers.
            var control: [@Sendable () -> Void] = []
            /// True while the loop thread is running handlers/jobs — i.e. NOT parked in `epoll_wait`.
            ///
            /// An off-loop caller writes the `eventfd` only when this is `false`; an on-loop caller (the
            /// pinned serve task — the R4 no-hop hot path) skips the `write`+`read` wakeup pair, because
            /// the loop re-drains the inbox and re-checks the readiness set before it parks again (audit
            /// — per-request wakeup elimination). Guarded by the inbox `Mutex` so the block-decision
            /// (`onLoop = false` + `isEmpty`) and an off-loop enqueue serialize: no lost wakeup.
            var onLoop = false
            /// True once the loop thread has run its final drain and exited.
            ///
            /// Work that arrives after that runs on the caller's thread, since no loop will ever drain it — the
            /// Linux twin of `KqueueEventLoop.Inbox.exited`, which records the hang it prevents.
            var exited = false
            var isEmpty: Bool { jobs.isEmpty && control.isEmpty }
        }

        init() throws {
            // CLOEXEC keeps these fds from leaking across a prefork `exec` (matches POSIXSocket hygiene).
            // Fail loud on syscall failure (fd exhaustion): a `-1` epfd would make every epoll call a
            // silent no-op, leaving the server accepting connections it never serves.
            let fd = epoll_create1(Int32(EPOLL_CLOEXEC))
            guard fd >= 0 else {
                throw TransportError.ioFailed("epoll_create1 failed (errno \(errno))")
            }
            epfd = fd
            // Through the CEpoll shim: Glibc's modulemap exposes neither <sys/eventfd.h> nor the
            // EFD_* flags on any current toolchain (the same gap as <sys/epoll.h> itself).
            let wake = CEpoll_eventfd(0, CEpoll_eventfd_wakeup_flags())
            guard wake >= 0 else {
                close(fd)
                throw TransportError.ioFailed("eventfd failed (errno \(errno))")
            }
            wakeFD = wake
            // Level-triggered EPOLLIN (no EPOLLONESHOT) so the wakeup source stays armed for the loop's life.
            var event = unsafe epoll_event()
            unsafe event.events = EPOLLIN.rawValue
            unsafe event.data.fd = wake
            _ = unsafe epoll_ctl(fd, EPOLL_CTL_ADD, wake, &event)
        }

        deinit {
            // The descriptors live as long as the loop object, not the loop thread: a registration or wakeup
            // racing the loop's exit must find them valid (never polled again), never a number reused since.
            close(wakeFD)
            close(epfd)
        }

        /// Starts the run loop on its dedicated thread (one long-running block, not a re-scheduled poll).
        func start() {
            thread.async { [self] in
                runLoop()
            }
        }

        /// Stops the loop; the wakeup makes it leave the `epoll_wait` it is blocked in and exit this turn.
        func stop() {
            registry.withLock { $0.isRunning = false }
            triggerWakeup()
        }

        // MARK: - TaskExecutor

        /// Enqueues a pinned task's job to run on the loop thread next turn, waking the loop only when
        /// the enqueue came from off-loop (an on-loop resume is drained by the current turn).
        ///
        /// Once the loop thread has exited, hop asynchronously onto `thread` rather than calling
        /// `runSynchronously` re-entrantly on the caller's thread (prevents `swift_task_cancelImpl`
        /// lock-ownership aborts when cancellation races transport shutdown, issue #3).
        func enqueue(_ job: consuming ExecutorJob) {
            let unowned = UnownedJob(job)
            let (offLoop, exited) = inbox.withLock { inbox -> (Bool, Bool) in
                guard !inbox.exited else {
                    return (false, true)
                }
                inbox.jobs.append(unowned)
                return (!inbox.onLoop, false)
            }
            if exited {
                thread.async { [self] in
                    unsafe unowned.runSynchronously(on: asUnownedTaskExecutor())
                }
            }
            else if offLoop {
                triggerWakeup()
            }
        }

        // MARK: - Readiness registration

        /// Registers one-shot interest in `fd` becoming readable; `handler` runs once when it does.
        ///
        /// Returns `false` — with `handler` dropped, not retained — when the kernel refuses the
        /// registration (`EBADF`: `fd` was already closed by a concurrent ``closeDescriptor(_:)``,
        /// e.g. a cancelled receive that raced this park). The caller must then fail its parked
        /// waiter itself: parking behind a registration that can never fire would leak the
        /// continuation, and probing the fd instead could touch a descriptor *number* the kernel has
        /// since reused. Mirrors ``KqueueEventLoop/waitReadable(_:_:)``.
        @discardableResult
        func waitReadable(_ fd: Int32, _ handler: @escaping @Sendable () -> Void) -> Bool {
            wait(fd, handler, direction: \.readHandlers)
        }

        /// Registers one-shot interest in `fd` becoming writable; `handler` runs once when it does.
        ///
        /// Returns `false` with `handler` dropped when the registration is refused — see
        /// ``waitReadable(_:_:)``.
        @discardableResult
        func waitWritable(_ fd: Int32, _ handler: @escaping @Sendable () -> Void) -> Bool {
            wait(fd, handler, direction: \.writeHandlers)
        }

        /// Parks `handler` on `fd` in `direction` and arms it; false, with the waiter removed, when nothing will
        /// deliver the event: the kernel refused the registration, or the loop has exited (see `Inbox.exited`)
        /// and no close took the waiter first.
        private func wait(
            _ fd: Int32,
            _ handler: @escaping @Sendable () -> Void,
            direction: WritableKeyPath<Registry, [Int32: [Waiter]]>
        ) -> Bool {
            let id = registry.withLock { $0.park(handler, fd: fd, direction: direction) }
            guard !inbox.withLock(\.exited), arm(fd) else {
                _ = registry.withLock { $0.unpark(id: id, fd: fd, direction: direction) }
                return false
            }
            if inbox.withLock(\.exited),
                registry.withLock({ $0.unpark(id: id, fd: fd, direction: direction) })
            {
                return false
            }
            wakeIfOffLoop()
            return true
        }

        /// Drops any pending interest in `fd` and closes it **on the loop thread**, so a close never races
        /// an in-flight handler and the fd number cannot be reused under one.
        func closeDescriptor(_ fd: Int32) {
            enqueueClose(fd, then: nil)
        }

        /// Closes `fd` on the loop thread and runs `completion` there, strictly after `close(2)` returned.
        ///
        /// The Linux twin of ``KqueueEventLoop/closeDescriptor(_:then:)``, and the reason it exists is
        /// the same: it lets ``POSIXEpollTransport/shutdown()`` suspend until the listening descriptor is
        /// genuinely gone. The Linux job is where the defect was first *observed* — an immediate rebind
        /// of the same port failed `bind(2)` with `EADDRINUSE`, errno 98 here against 48 on Darwin — even
        /// though the racing code path is shared with the kqueue backbones.
        func closeDescriptor(_ fd: Int32, then completion: @escaping @Sendable () -> Void) {
            enqueueClose(fd, then: completion)
        }

        /// How much control work (closes, cancels) is queued for the loop thread but not yet run.
        ///
        /// The seam that makes the synchronous-close contract machine-checkable — see
        /// ``KqueueEventLoop/queuedControlWork``, which also records why this is an `Atomic` mirror of
        /// `inbox.control.count` rather than a read of it.
        var queuedControlWork: Int {
            controlBacklog.load(ordering: .acquiring)
        }

        /// How many times the loop has returned from `epoll_wait`; an idle loop adds none.
        var turns: UInt64 {
            turnCount.load(ordering: .relaxed)
        }

        private func enqueueClose(_ fd: Int32, then completion: (@Sendable () -> Void)?) {
            let work: @Sendable () -> Void = { [self] in
                let parked = registry.withLock { registry -> [Waiter] in
                    registry.registered.remove(fd)
                    return (registry.readHandlers.removeValue(forKey: fd) ?? [])
                        + (registry.writeHandlers.removeValue(forKey: fd) ?? [])
                }
                // Remove before close (a closed fd auto-leaves the set, but explicit DEL is race-free).
                _ = epoll_ctl(epfd, EPOLL_CTL_DEL, fd, nil)
                close(fd)
                // Resume any parked waiter so a cancelled/closed receive/send doesn't leak its
                // continuation: invoked after close, the handler hits EBADF and resumes with an error.
                for waiter in parked {
                    waiter.handler()
                }
                completion?()
            }
            let (offLoop, exited) = inbox.withLock { inbox -> (Bool, Bool) in
                guard !inbox.exited else {
                    return (false, true)
                }
                controlBacklog.add(1, ordering: .releasing)
                inbox.control.append(work)
                return (!inbox.onLoop, false)
            }
            if exited {
                // No loop thread any more, so no in-flight handler to serialize against: close here.
                work()
            }
            else if offLoop {
                triggerWakeup()
            }
        }

        // MARK: - The run loop

        private func runLoop() {
            var events = unsafe [epoll_event](repeating: epoll_event(), count: 256)
            // The drain's double buffer, owned by the loop thread for its whole life — see
            // ``drainInbox(jobs:control:until:)`` and the identical twin in `KqueueEventLoop`.
            var jobs: [UnownedJob] = []
            var control: [@Sendable () -> Void] = []
            while registry.withLock(\.isRunning) {
                // Return at once (timeout 0) when work is queued so pinned continuations are not delayed;
                // an idle loop blocks with no timeout (-1), since every off-loop enqueue, close and `stop()`
                // writes the eventfd. Clearing `onLoop` and reading `isEmpty` under one lock is the block-decision: it
                // serializes with an off-loop enqueue so work added the instant before we park still
                // wakes us (no lost wakeup).
                let idle = inbox.withLock { inbox -> Bool in
                    inbox.onLoop = false
                    return inbox.isEmpty
                }
                let count = events.withUnsafeMutableBufferPointer { buffer -> Int32 in
                    guard let base = buffer.baseAddress else {
                        return 0
                    }
                    return unsafe epoll_wait(epfd, base, Int32(buffer.count), idle ? -1 : 0)
                }
                turnCount.add(1, ordering: .relaxed)
                // Back in the processing region: on-loop callers (the pinned serve task) now skip the
                // wakeup, because this turn re-drains the inbox before parking again.
                inbox.withLock { $0.onLoop = true }
                if count > 0 {
                    for index in 0 ..< Int(count) {
                        let event = unsafe events[index]
                        if unsafe event.data.fd == wakeFD {
                            drainWake()  // a bare wakeup — reset the eventfd counter and move on
                            continue
                        }
                        unsafe dispatch(event)
                    }
                }
                // Bounded by the fairness quantum: unbounded, one saturating source starves every
                // other socket on this reactor (PERF-1).
                let budget = ReactorQuantum.nanoseconds() &+ ReactorQuantum.drainNanoseconds
                while !inbox.withLock(\.isEmpty), registry.withLock(\.isRunning) {
                    guard drainInbox(jobs: &jobs, control: &control, until: budget) else {
                        // Over quantum; the remainder is back in the inbox, readiness goes first.
                        break
                    }
                }
            }
            // `isRunning` just went false (a concurrent `stop()`). The inner drain above is gated on
            // `isRunning` too, so a `closeDescriptor`/`enqueue` control-closure that raced the flip could
            // be skipped by that gate and left stranded, permanently parking whatever continuation it
            // would have resumed (the teardown-drain race behind the intermittent `GracefulDrainTests`
            // hang — mirrors the identical fix in `KqueueEventLoop.runLoop()`). One final UNCONDITIONAL
            // drain closes that window: anything enqueued up to this point is guaranteed to run — fd
            // closed, continuation resumed — before the loop thread exits.
            // The last look at the inbox and `exited` are one critical section: work enqueued before it is
            // drained here, work enqueued after it runs on its caller's thread (see `Inbox.exited`).
            while !inbox.withLock({ inbox in
                inbox.exited = inbox.isEmpty
                return inbox.exited
            }) {
                // No budget on the teardown drain: its whole purpose is that nothing is stranded.
                _ = drainInbox(jobs: &jobs, control: &control, until: .max)
            }
        }

        /// Runs one batch of the inbox on the loop thread; returns whether it finished within `budget`.
        ///
        /// `jobs`/`control` are the caller's long-lived double buffer. Swapping them with the inbox's
        /// arrays — rather than copying the arrays out and calling `removeAll(keepingCapacity:)` — is
        /// what makes the drain allocation-free in steady state: a copy leaves both the inbox's `var`
        /// and the local holding the same buffer, so the very next `removeAll` sees a non-unique
        /// reference and reallocates, defeating `keepingCapacity` on every single drain.
        ///
        /// Control work always runs in full and is never deferred by the budget: a close or cancel held
        /// back behind a job flood is a parked continuation left stranded.
        private func drainInbox(
            jobs: inout [UnownedJob],
            control: inout [@Sendable () -> Void],
            until budget: UInt64
        ) -> Bool {
            inbox.withLock { inbox in
                swap(&inbox.jobs, &jobs)
                swap(&inbox.control, &control)
                // Queued-but-not-yet-run: this batch is about to RUN, so it leaves the backlog here —
                // see the twin in ``KqueueEventLoop/drainInbox(jobs:control:until:)``.
                controlBacklog.subtract(control.count, ordering: .releasing)
            }
            for closure in control {
                closure()
            }
            control.removeAll(keepingCapacity: true)

            var index = 0
            while index < jobs.count {
                // The clock is read once per stride, not per job.
                let stride = min(jobs.count, index &+ ReactorQuantum.clockCheckStride)
                while index < stride {
                    unsafe jobs[index].runSynchronously(on: asUnownedTaskExecutor())
                    index &+= 1
                }
                if index < jobs.count, ReactorQuantum.nanoseconds() >= budget {
                    break
                }
            }
            let finished = index == jobs.count
            if !finished {
                // Hand the tail back at the FRONT, so nothing is dropped and FIFO order holds across
                // the readiness turn this yields to.
                let remainder = Array(jobs[index...])
                inbox.withLock { $0.jobs.insert(contentsOf: remainder, at: 0) }
            }
            jobs.removeAll(keepingCapacity: true)
            return finished
        }

        private func dispatch(_ event: epoll_event) {
            let fd = unsafe event.data.fd
            let ready = unsafe event.events
            // A hangup/error wakes both directions so a parked read/send completes (read→EOF, send→EPIPE).
            let hangup = ready & (EPOLLHUP.rawValue | EPOLLERR.rawValue) != 0
            let isReadable = hangup || (ready & EPOLLIN.rawValue != 0)
            let isWritable = hangup || (ready & EPOLLOUT.rawValue != 0)
            let waiters: [Waiter] = registry.withLock { registry in
                (isReadable ? registry.readHandlers.removeValue(forKey: fd) ?? [] : [])
                    + (isWritable ? registry.writeHandlers.removeValue(forKey: fd) ?? [] : [])
            }
            for waiter in waiters {
                waiter.handler()
            }
            // `EPOLLONESHOT` disarmed the whole fd; re-arm if a handler in the other direction is still
            // pending (or the fired handler re-armed itself). A redundant `MOD` with the same mask is
            // fine. A refused re-arm (the fd died under us) fails the still-parked handlers here — on
            // the loop thread, serialized with the close sweep — so no waiter leaks behind it.
            // `isEmpty == false`, not `!= nil`: the tables now hold lists, and an empty list would
            // re-arm for a direction with nobody parked on it.
            let stillPending = registry.withLock {
                $0.readHandlers[fd]?.isEmpty == false || $0.writeHandlers[fd]?.isEmpty == false
            }
            if stillPending, !arm(fd) {
                let stranded = registry.withLock { registry -> [Waiter] in
                    (registry.readHandlers.removeValue(forKey: fd) ?? [])
                        + (registry.writeHandlers.removeValue(forKey: fd) ?? [])
                }
                for waiter in stranded {
                    waiter.handler()
                }
            }
        }

        /// (Re)arms `fd` for whichever directions currently have a pending handler, as a single
        /// `EPOLLONESHOT` registration — `EPOLL_CTL_ADD` the first time, `EPOLL_CTL_MOD` thereafter.
        ///
        /// Returns whether the kernel accepted the registration; on a refused first `ADD` the fd is
        /// dropped from `registered` again so a later attempt retries the `ADD`.
        private func arm(_ fd: Int32) -> Bool {
            let (mask, alreadyRegistered): (UInt32, Bool) = registry.withLock { registry in
                var events = EPOLLONESHOT.rawValue
                if registry.readHandlers[fd]?.isEmpty == false { events |= EPOLLIN.rawValue }
                if registry.writeHandlers[fd]?.isEmpty == false { events |= EPOLLOUT.rawValue }
                let was = registry.registered.contains(fd)
                registry.registered.insert(fd)
                return (events, was)
            }
            var event = unsafe epoll_event()
            unsafe event.events = mask
            unsafe event.data.fd = fd
            let operation = alreadyRegistered ? EPOLL_CTL_MOD : EPOLL_CTL_ADD
            let accepted = unsafe epoll_ctl(epfd, operation, fd, &event) >= 0
            if !accepted, !alreadyRegistered {
                registry.withLock { _ = $0.registered.remove(fd) }
            }
            return accepted
        }

        /// Resets the `eventfd` counter after a wakeup (EFD_NONBLOCK, so this never blocks).
        private func drainWake() {
            var counter: UInt64 = 0
            _ = withUnsafeMutableBytes(of: &counter) { unsafe read(wakeFD, $0.baseAddress, 8) }
        }

        /// Writes the `eventfd` so a blocked `epoll_wait` returns immediately (thread-safe).
        private func triggerWakeup() {
            var one: UInt64 = 1
            _ = withUnsafeBytes(of: &one) { unsafe write(wakeFD, $0.baseAddress, 8) }
        }

        /// Wakes the loop only when called from off the loop thread; on-loop callers (the pinned serve
        /// task parking on a read/write) skip it — the loop re-checks the readiness set before parking
        /// again (audit — per-request wakeup elimination).
        private func wakeIfOffLoop() {
            if inbox.withLock(\.onLoop) == false {
                triggerWakeup()
            }
        }
    }

#endif
