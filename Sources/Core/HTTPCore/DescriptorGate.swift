internal import Dispatch
internal import Synchronization

//
//  DescriptorGate.swift
//  HTTPCore
//
//  CWE-672 / CWE-362: a socket descriptor is a NUMBER the kernel reuses for the next socket any
//  thread opens once it is closed. A connection that checked "not closed" and then made a syscall
//  — or registered readiness interest — on its number could, after a concurrent close, act on an
//  unrelated socket: a parked send wrote the rest of its response into another connection
//  (`DescriptorReuseTests`, found 2026-12-08).
//
//  Shared by every component that owns a raw descriptor: the POSIX transport backbones and the
//  portable QUIC client and server, whose UDP sends raced their own close the same way (a QUIC
//  packet was found inside an HTTP/1.1 response, 2026-12-08).
//
//  The gate tracks in-flight operations under a brief lock so independent syscalls (e.g. UDP
//  `recv` and `send` on the same descriptor) run concurrently without serialising on one mutex,
//  while `seal` rejects every later entry and waits until all in-flight bodies finish before the
//  owner closes the descriptor.
//

/// Close-aware access barrier for one connection's socket descriptor.
package final class DescriptorGate: Sendable {
    private struct State {
        var open = true
        var inFlight = 0
        var drainWaiter: DispatchSemaphore?
    }

    private let descriptor: Int32
    private let state = Mutex(State())

    /// Guards `descriptor`, which the gate's owner closes only after ``seal()``.
    package init(_ descriptor: Int32) {
        self.descriptor = descriptor
    }

    /// Runs `body` with the descriptor while it is open; `nil` once the gate is sealed.
    ///
    /// `body` must not block or suspend: a ``seal()`` waits for all in-flight calls to return.
    package func withOpen<Result, Failure: Error>(
        _ body: (Int32) throws(Failure) -> Result
    ) throws(Failure) -> Result? {
        let entered = state.withLock { st -> Bool in
            guard st.open else {
                return false
            }
            st.inFlight += 1
            return true
        }
        guard entered else {
            return nil
        }
        defer {
            let waiter = state.withLock { st -> DispatchSemaphore? in
                st.inFlight -= 1
                guard !st.open, st.inFlight == 0 else {
                    return nil
                }
                let w = st.drainWaiter
                st.drainWaiter = nil
                return w
            }
            waiter?.signal()
        }
        return try body(descriptor)
    }

    deinit {
        // The owner closes the descriptor after `seal()`; the gate holds no resource of its own.
    }

    /// Refuses every later ``withOpen(_:)`` and waits until every in-flight call has returned.
    ///
    /// Returns `true` the first time only; after it the caller may close the descriptor.
    package func seal() -> Bool {
        enum Action {
            case alreadyClosed
            case drainedNow
            case wait(DispatchSemaphore)
        }
        let action = state.withLock { st -> Action in
            guard st.open else {
                return .alreadyClosed
            }
            st.open = false
            if st.inFlight == 0 {
                return .drainedNow
            }
            let sem = DispatchSemaphore(value: 0)
            st.drainWaiter = sem
            return .wait(sem)
        }
        switch action {
            case .alreadyClosed:
                return false
            case .drainedNow:
                return true
            case .wait(let sem):
                sem.wait()
                return true
        }
    }
}
