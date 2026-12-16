//
//  ReadinessPoller.swift
//  HTTPTransport
//
//  The kernel readiness source under the Linux event loop: one-shot interest per descriptor, a wait, and a wake from
//  another thread. `epoll(7)` and `io_uring(7)` are two implementations of the same four operations, so the loop's
//  registry, inbox, fairness quantum and shutdown protocol exist once and both backbones inherit their fixes.
//

#if canImport(Glibc) || canImport(Musl)

    /// A one-shot readiness multiplexer.
    ///
    /// Every method may be called from any thread except ``poll(into:block:)``, which only the loop thread calls.
    protocol ReadinessPoller: Sendable {
        /// (Re)arms one-shot interest in `fd` for `mask`.
        ///
        /// `alreadyRegistered` says an earlier arm succeeded and has not been disarmed. Returns whether the kernel
        /// accepted it (`false`: the descriptor is already closed).
        func arm(_ fd: Int32, mask: UInt32, alreadyRegistered: Bool) -> Bool

        /// Drops interest in `fd`. Called on the loop thread immediately before `close(fd)`.
        func disarm(_ fd: Int32)

        /// Replaces `ready` with the events that are ready, waiting for at least a wakeup when `block` is `true`.
        ///
        /// An empty result is normal: a wakeup, or a stale event for a descriptor that was re-armed or closed
        /// meanwhile.
        func poll(into ready: inout [PolledEvent], block: Bool)

        /// Makes a blocked ``poll(into:block:)`` return. Thread-safe.
        func wake()
    }
#endif
