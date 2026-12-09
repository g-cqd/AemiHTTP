//
//  KqueueEventLoop+RunLoop.swift
//  HTTPTransport
//
//  Run loop, readiness batch dispatch, inbox draining, and `EVFILT_USER` wakeup primitives for
//  ``KqueueEventLoop`` (both single-worker and shared-kqueue multi-worker modes).
//

internal import Darwin
internal import Synchronization

extension KqueueEventLoop {
    // MARK: - The run loop

    func runLoop() {
        let maxEvents = workerCount == 1 ? 256 : 16
        var events = unsafe [KEvent](repeating: KEvent(), count: maxEvents)
        // The drain's double buffer, owned by this worker for its whole life.
        var jobs: [UnownedJob] = []
        var control: [@Sendable () -> Void] = []
        var registrations: [PendingRegistration] = []
        var readyWaiters: [Waiter] = []
        var changes: [KEvent] = unsafe []
        var enteredActive = false
        while registry.withLock(\.isRunning) {
            let idle = inbox.withLock { inbox -> Bool in
                if enteredActive {
                    inbox.activeWorkers -= 1
                    enteredActive = false
                }
                swap(&inbox.registrations, &registrations)
                let willPark = inbox.isEmpty
                if willPark { inbox.parkedWorkers += 1 }
                return willPark
            }
            for pending in registrations {
                unsafe changes.append(
                    KEvent(
                        ident: UInt(pending.fd),
                        filter: pending.filter,
                        flags: UInt16(EV_ADD | EV_ONESHOT),
                        fflags: 0,
                        data: 0,
                        udata: nil
                    )
                )
            }
            registrations.removeAll(keepingCapacity: true)
            let immediately = timespec(tv_sec: 0, tv_nsec: 0)
            let count = changes.withUnsafeBufferPointer { changeList in
                events.withUnsafeMutableBufferPointer { buffer in
                    withUnsafePointer(to: immediately) { zero in
                        unsafe kevent(
                            kq,
                            changeList.baseAddress,
                            Int32(changeList.count),
                            buffer.baseAddress,
                            Int32(buffer.count),
                            idle ? nil : zero
                        )
                    }
                }
            }
            turns.record()
            unsafe changes.removeAll(keepingCapacity: true)
            inbox.withLock { inbox in
                if idle { inbox.parkedWorkers -= 1 }
                inbox.activeWorkers += 1
                enteredActive = true
            }
            if count > 0 {
                unsafe dispatchBatch(events, count: Int(count), waiters: &readyWaiters)
            }
            let budget = ReactorQuantum.nanoseconds() &+ ReactorQuantum.drainNanoseconds
            while !inbox.withLock(\.isEmpty), registry.withLock(\.isRunning) {
                guard drainInbox(jobs: &jobs, control: &control, until: budget) else {
                    break
                }
                if workerCount > 1 {
                    // In shared-kqueue mode, return to `kevent` after each small batch so newly
                    // readable sockets are picked up promptly and no worker hoards work.
                    break
                }
            }
        }
        let isLastWorker = inbox.withLock { inbox -> Bool in
            if enteredActive {
                inbox.activeWorkers -= 1
                enteredActive = false
            }
            inbox.remainingWorkers -= 1
            return inbox.remainingWorkers == 0
        }
        guard isLastWorker else {
            return
        }
        while !inbox.withLock({ inbox in
            inbox.exited = inbox.isEmpty
            return inbox.exited
        }) {
            _ = drainInbox(jobs: &jobs, control: &control, until: .max, drainAll: true)
        }
    }

    /// Runs one batch of the inbox on the loop thread; returns whether it finished within `budget`.
    ///
    /// `jobs`/`control` are the caller's long-lived double buffer. Swapping them with the inbox's
    /// arrays — rather than copying the arrays out and calling `removeAll(keepingCapacity:)` — is what
    /// makes the drain allocation-free in steady state: a copy leaves both the inbox's `var` and the
    /// local holding the same buffer, so the very next `removeAll` sees a non-unique reference and
    /// reallocates, defeating `keepingCapacity` on every single drain.
    ///
    /// Control work always runs in full and is never deferred by the budget: a close or cancel held
    /// back behind a job flood is a parked continuation left stranded, which is the teardown-drain hang
    /// the unconditional final drain exists to prevent.
    private func drainInbox(
        jobs: inout [UnownedJob],
        control: inout [@Sendable () -> Void],
        until budget: UInt64,
        drainAll: Bool = false
    ) -> Bool {
        let sliceLimit = (workerCount == 1 || drainAll) ? Int.max : 4
        let wakeHelper = inbox.withLock { inbox -> Bool in
            swap(&inbox.control, &control)
            controlBacklog.subtract(control.count, ordering: .releasing)
            let available = inbox.pendingJobCount
            guard available > 0 else {
                return false
            }
            if inbox.jobHead == 0, available <= sliceLimit {
                swap(&inbox.jobs, &jobs)
                return false
            }
            let take = min(available, sliceLimit)
            let end = inbox.jobHead + take
            jobs.append(contentsOf: inbox.jobs[inbox.jobHead ..< end])
            inbox.jobHead = end
            if inbox.jobHead == inbox.jobs.count {
                inbox.jobs.removeAll(keepingCapacity: true)
                inbox.jobHead = 0
                return false
            }
            if inbox.jobHead >= 64, inbox.jobHead * 2 >= inbox.jobs.count {
                inbox.jobs = Array(inbox.jobs[inbox.jobHead...])
                inbox.jobHead = 0
            }
            return workerCount > 1 && inbox.parkedWorkers > 0
        }
        if wakeHelper {
            triggerWakeup()
        }
        for closure in control {
            closure()
        }
        control.removeAll(keepingCapacity: true)

        var index = 0
        while index < jobs.count {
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
            let remainder = Array(jobs[index...])
            inbox.withLock { inbox in
                if inbox.jobHead > 0 {
                    inbox.jobs = remainder + Array(inbox.jobs[inbox.jobHead...])
                    inbox.jobHead = 0
                }
                else {
                    inbox.jobs.insert(contentsOf: remainder, at: 0)
                }
            }
        }
        jobs.removeAll(keepingCapacity: true)
        return finished
    }

    /// Resumes **every** waiter parked on this descriptor in this direction.
    ///
    /// Not just the newest: readiness is level information, so a waiter that finds the descriptor
    /// already drained by a peer simply gets `EAGAIN` and re-parks. Resuming one and forgetting the
    /// rest is what left continuations suspended forever.
    /// Looks up and removes all ready waiters for a `kevent` batch under one lock acquisition,
    /// then invokes them outside the lock (avoids N lock acquisitions per `kevent` return).
    private func dispatchBatch(
        _ events: [KEvent],
        count: Int,
        waiters toRun: inout [Waiter]
    ) {
        if count == 1 {
            let event = unsafe events[0]
            if Int32(unsafe event.filter) != EVFILT_USER {
                unsafe dispatch(event)
            }
            return
        }
        registry.withLock { registry in
            for index in 0 ..< count {
                let event = unsafe events[index]
                let filter = Int32(unsafe event.filter)
                if filter == EVFILT_USER { continue }
                let fd = Int32(unsafe event.ident)
                if filter == EVFILT_READ {
                    if let ready = registry.readHandlers.removeValue(forKey: fd) {
                        toRun.append(contentsOf: ready)
                    }
                }
                else if filter == EVFILT_WRITE {
                    if let ready = registry.writeHandlers.removeValue(forKey: fd) {
                        toRun.append(contentsOf: ready)
                    }
                }
            }
        }
        for waiter in toRun {
            waiter.handler()
        }
        toRun.removeAll(keepingCapacity: true)
    }

    private func dispatch(_ event: KEvent) {
        let fd = Int32(unsafe event.ident)
        let waiters: [Waiter] = registry.withLock { registry in
            if Int32(unsafe event.filter) == EVFILT_READ {
                return registry.readHandlers.removeValue(forKey: fd) ?? []
            }
            if Int32(unsafe event.filter) == EVFILT_WRITE {
                return registry.writeHandlers.removeValue(forKey: fd) ?? []
            }
            return []
        }
        for waiter in waiters {
            waiter.handler()
        }
    }

    /// Adds a one-shot `EV_ADD` registration, reporting whether the kernel accepted it.
    ///
    /// `false` (`EBADF` after a concurrent close is the practical case) means no readiness event will
    /// ever fire for this registration — the caller unwinds the waiter it parked (see
    /// ``waitReadable(_:_:)``).
    ///
    /// While the loop is running (`onLoop`), the change is instead deferred into its next `kevent`
    /// call (``Inbox/registrations``) and reported accepted: the waiter is already parked, so the failure
    /// this return value exists for is covered either way — a close resumes every waiter parked on
    /// the fd, and a late `EV_ERROR` dispatches like a spurious wakeup.
    func register(fd: Int32, filter: Int32) -> Bool {
        var event = unsafe KEvent(
            ident: UInt(fd),
            filter: Int16(filter),
            flags: UInt16(EV_ADD | EV_ONESHOT),
            fflags: 0,
            data: 0,
            udata: nil
        )
        let deferred = inbox.withLock { inbox -> Bool in
            guard inbox.activeWorkers > 0, !inbox.exited else {
                return false
            }
            inbox.registrations.append(PendingRegistration(fd: fd, filter: Int16(filter)))
            return true
        }
        if deferred {
            return true
        }
        let accepted = unsafe kevent(kq, &event, 1, nil, 0, nil) >= 0
        if inbox.withLock({ $0.activeWorkers == 0 }) {
            triggerWakeup()
        }
        return accepted
    }

    /// Adds the `EVFILT_USER` wakeup source once, at loop start (`EV_CLEAR` = auto-reset each delivery).
    func registerWakeup() {
        var event = unsafe KEvent(
            ident: Self.wakeIdent,
            filter: Int16(EVFILT_USER),
            flags: UInt16(EV_ADD | EV_CLEAR),
            fflags: 0,
            data: 0,
            udata: nil
        )
        _ = unsafe kevent(kq, &event, 1, nil, 0, nil)
    }

    /// Fires the `EVFILT_USER` source so one blocked `kevent` returns immediately (thread-safe).
    func triggerWakeup() {
        var event = unsafe KEvent(
            ident: Self.wakeIdent,
            filter: Int16(EVFILT_USER),
            flags: workerCount == 1 ? 0 : UInt16(EV_ADD | EV_ONESHOT),
            fflags: UInt32(NOTE_TRIGGER),
            data: 0,
            udata: nil
        )
        _ = unsafe kevent(kq, &event, 1, nil, 0, nil)
    }

    /// Fires a level-triggered `EVFILT_USER` event so every parked worker — including any that
    /// races into `kevent` after `isRunning` flipped — wakes immediately and exits `runLoop()`.
    func triggerStopWakeups() {
        var event = unsafe KEvent(
            ident: Self.wakeIdent &+ 1,
            filter: Int16(EVFILT_USER),
            flags: UInt16(EV_ADD | EV_ENABLE),
            fflags: UInt32(NOTE_TRIGGER),
            data: 0,
            udata: nil
        )
        _ = unsafe kevent(kq, &event, 1, nil, 0, nil)
    }
}
