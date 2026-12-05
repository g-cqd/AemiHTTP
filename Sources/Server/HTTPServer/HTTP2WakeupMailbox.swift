//
//  HTTP2WakeupMailbox.swift
//  HTTPServer
//
//  A single-consumer, multi-producer wakeup mailbox for an HTTP/2 connection that supports
//  batch-draining (`drainBatch`) in addition to suspending when empty.
//
//  Why not `AsyncStream<HTTP2Wakeup>`? `AsyncStream`'s `for await` yields one element at a time and
//  provides no way to know whether 15 more `.requestReady` wakeups are already queued right behind
//  the current one. Under multiplexed HTTP/2 load (e.g. 16 concurrent streams completing in quick
//  succession), draining one wakeup → calling `flushHTTP2` (`connection.send`) → next wakeup forces
//  16 separate `write(2)` syscalls and 16 `sendDeadline.arm/disarm` lock acquisitions instead of 1.
//  Draining every currently-queued wakeup in one batch lets the consumer apply all ready responses /
//  chunks to the sans-I/O `HTTP2Connection` engine and coalesce their wire frames into ONE
//  `connection.send` syscall — with zero added latency when only one wakeup is pending (it drains a
//  batch of 1 and flushes immediately).
//

internal import Synchronization

/// Multi-producer, single-consumer batch-draining mailbox for ``HTTP2Wakeup``.
final class HTTP2WakeupMailbox: HTTP2WakeupSink, Sendable {
    private struct State {
        var queue: [HTTP2Wakeup] = []
        var waiter: CheckedContinuation<Void, Never>?
        var finished = false
    }

    private let state = Mutex<State>(State())

    deinit {
        // Any parked waiter is resumed by `finish()`.
    }

    /// Enqueues a wakeup, resuming the consumer if it is parked waiting for work.
    func enqueue(_ wakeup: HTTP2Wakeup) {
        yield(wakeup)
    }

    /// Enqueues a wakeup, resuming the consumer if it is parked waiting for work.
    func yield(_ wakeup: HTTP2Wakeup) {
        let waiter = state.withLock { state -> CheckedContinuation<Void, Never>? in
            guard !state.finished else {
                return nil
            }
            state.queue.append(wakeup)
            let pending = state.waiter
            state.waiter = nil
            return pending
        }
        waiter?.resume()
    }

    /// Marks the mailbox finished and wakes a parked consumer.
    func finish() {
        let waiter = state.withLock { state -> CheckedContinuation<Void, Never>? in
            state.finished = true
            let pending = state.waiter
            state.waiter = nil
            return pending
        }
        waiter?.resume()
    }

    /// Drains all currently queued wakeups into `batch`, suspending only when the queue is empty.
    ///
    /// Reuses `batch`'s storage via `swap`. Returns `false` once finished and fully drained.
    func drainBatch(into batch: inout [HTTP2Wakeup]) async -> Bool {
        batch.removeAll(keepingCapacity: true)
        while true {
            let result = state.withLock { state -> Int in
                if !state.queue.isEmpty {
                    swap(&state.queue, &batch)
                    return 1
                }
                return state.finished ? -1 : 0
            }
            if result > 0 {
                return true
            }
            if result < 0 {
                return false
            }
            await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                let wakeImmediately = state.withLock { state -> Bool in
                    if !state.queue.isEmpty || state.finished {
                        return true
                    }
                    state.waiter = continuation
                    return false
                }
                if wakeImmediately {
                    continuation.resume()
                }
            }
        }
    }
}
