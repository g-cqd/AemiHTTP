//
//  POSIXAcceptScheduling.swift
//  HTTPTransport
//
//  Shared Swift-Concurrency scheduling helpers for accept re-arm (admission hysteresis resume) and
//  fd-exhaustion backoff (`EMFILE`/`ENFILE`, audit F-EMFILE) across the POSIX event-loop
//  transports (``POSIXKqueueTransport``, ``POSIXEpollTransport``, and ``SwiftSystemTransport``).
//
//  Replaces three duplicated per-transport GCD `backoffQueue`s with `AemiRuntime.TaskProvider`
//  tasks and `Task.sleep`.
//

internal import HTTPConcurrency

/// Schedules accept re-arm and backoff off the event loop via `AemiRuntime.TaskProvider`.
enum POSIXAcceptScheduling {
    /// Schedules `rearm` asynchronously off the current event loop.
    static func scheduleRearm(
        using provider: any TaskProvider,
        _ rearm: @escaping @Sendable () -> Void
    ) {
        provider.task {
            rearm()
        }
    }

    /// Waits `POSIXSocket.acceptBackoffMilliseconds` via `Task.sleep` and then invokes `rearm`.
    static func scheduleBackoff(
        using provider: any TaskProvider,
        _ rearm: @escaping @Sendable () -> Void
    ) {
        let delay = Duration.milliseconds(POSIXSocket.acceptBackoffMilliseconds)
        provider.task {
            try? await Task.sleep(for: delay)
            rearm()
        }
    }
}
