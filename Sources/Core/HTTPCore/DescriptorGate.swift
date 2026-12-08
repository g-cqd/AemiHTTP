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
//  portable QUIC client and server, whose UDP sends raced their own close the same way (a QUIC packet
//  was found inside an HTTP/1.1 response, 2026-12-08).
//
//  The gate makes "still open" and "use the number" one atomic step. Every syscall and readiness
//  registration of a connection runs inside `withOpen`; `seal` waits out the one in flight and
//  refuses all later ones, and only then may the number be closed. Bodies are single non-blocking
//  syscalls or registrations, so the lock is held for microseconds and never across a suspension.
//

/// Exclusive, close-aware access to one connection's socket descriptor.
package final class DescriptorGate: Sendable {
    private let descriptor: Int32
    private let open = Mutex(true)

    /// Guards `descriptor`, which the gate's owner closes only after ``seal()``.
    package init(_ descriptor: Int32) {
        self.descriptor = descriptor
    }

    /// Runs `body` with the descriptor while it is open; `nil` once the gate is sealed.
    ///
    /// `body` must not block or suspend: a ``seal()`` waits for it.
    package func withOpen<Result, Failure: Error>(
        _ body: (Int32) throws(Failure) -> Result
    ) throws(Failure) -> Result? {
        try open.withLock { (isOpen: inout Bool) throws(Failure) -> Result? in
            guard isOpen else {
                return nil
            }
            return try body(descriptor)
        }
    }

    deinit {
        // The owner closes the descriptor after `seal()`; the gate holds no resource of its own.
    }

    /// Refuses every later ``withOpen(_:)`` once the one in flight, if any, has returned.
    ///
    /// Returns `true` the first time only; after it the caller may close the descriptor.
    package func seal() -> Bool {
        open.withLock { isOpen in
            defer { isOpen = false }
            return isOpen
        }
    }
}
