//
//  IOURingPoller.swift
//  HTTPTransport
//
//  The `io_uring(7)` readiness source (Linux 5.13+): the same one-shot interest as ``EpollPoller``, expressed as
//  `IORING_OP_POLL_ADD`
//  requests on a ring from `AemiIOURing`.
//
//  What differs from epoll, and what this does about it:
//   - Batching. A re-arm made on the loop thread is only published; the next ``poll(into:block:)`` hands every
//     pending request to
//     the kernel in the same `io_uring_enter` that waits, so a turn that re-arms N descriptors costs one system call
//     where
//     `epoll_ctl` costs N plus the wait.
//   - Changing a mask. epoll replaces it with `EPOLL_CTL_MOD`; here the in-flight poll is cancelled and a new one
//     issued. Each request
//     carries a generation, so a completion for the replaced one (an `ECANCELED`, or a real event that raced the
//     cancel) is
//     recognised as stale and ignored. Nothing is lost: the new poll checks readiness when it is submitted.
//   - Closing. An in-flight poll holds a reference to the open file, and closing the descriptor does not cancel it
//     (epoll drops the
//     registration with the last reference; io_uring does not). So ``disarm(_:)`` cancels and submits the cancel
//     *before* the caller
//     closes, or the socket would stay open and the peer would never see the FIN.
//   - Waking. An off-thread wake is a no-op request that is submitted at once, which completes and returns the
//     blocked wait; there
//     is no eventfd.
//

#if canImport(AemiIOURing)

    internal import AemiIOURing
    internal import CEpoll
    internal import HTTPCore
    internal import Synchronization

    @safe
    final class IOURingPoller: ReadinessPoller, Sendable {
        private struct Armed {
            var generation: UInt32
            var mask: UInt32
        }

        private struct State {
            /// The poll currently in flight for each descriptor.
            var inflight: [Int32: Armed] = [:]
            var nextGeneration: UInt32 = 0
        }

        private let ring: IOURing
        private let state = Mutex<State>(State())
        /// User data of the wake-up and cancel requests.
        ///
        /// Descriptors `-1` and `-2` are never armed, so these cannot collide with a poll request.
        private static let wakeTag = UInt64.max
        private static let cancelTag = UInt64.max - 1

        /// `entries` bounds the requests published between two submissions, not the descriptors in flight.
        ///
        /// The completion queue is eight times larger, and the kernel holds anything beyond it until the next reap.
        init(entries: Int = 4_096) throws(TransportError) {
            do {
                // Hardened single-issuer ring with opcode allow-list (`IORING_REGISTER_RESTRICTIONS`):
                // falls back cleanly on kernels < 6.0 and refuses unsupported opcodes at the kernel boundary.
                unsafe ring = try IOURing(entries: entries, options: .restrictOpcodes)
            }
            catch {
                let reason =
                    "io_uring is unavailable on this kernel or forbidden by a sandbox: \(error)"
                throw TransportError.unsupported(reason)
            }
        }

        deinit {
            // The ring closes with `ring`, its last reference: requests still in flight are cancelled by the kernel.
        }

        func arm(_ fd: Int32, mask: UInt32, alreadyRegistered _: Bool) -> Bool {
            guard fd >= 0 else {
                return false
            }
            // `POLL_ADD` is one-shot by itself, so the epoll-only one-shot bit is dropped.
            let pollMask = mask & ~cUInt32(EPOLLONESHOT)
            return state.withLock { state in
                if let current = state.inflight[fd] {
                    if current.mask == pollMask {
                        return true  // already waiting for exactly this
                    }
                    let target = Self.tag(current.generation, fd)
                    unsafe ring.cancel(target: target, userData: Self.cancelTag)
                }
                state.nextGeneration &+= 1
                let generation = state.nextGeneration
                let tag = Self.tag(generation, fd)
                guard unsafe ring.pollAdd(fd: fd, events: pollMask, userData: tag) else {
                    state.inflight.removeValue(forKey: fd)
                    return false
                }
                state.inflight[fd] = Armed(generation: generation, mask: pollMask)
                return true
            }
        }

        func disarm(_ fd: Int32) {
            let current = state.withLock { $0.inflight.removeValue(forKey: fd) }
            guard let current else {
                return
            }
            unsafe ring.cancel(target: Self.tag(current.generation, fd), userData: Self.cancelTag)
            // The caller closes `fd` next: the cancel must reach the kernel first, so the poll lets go of the file.
            unsafe ring.submitNow()
        }

        func poll(into ready: inout [PolledEvent], block: Bool) {
            ready.removeAll(keepingCapacity: true)
            unsafe ring.wait(block: block)
            unsafe ring.drainCompletions { completion in
                let tag = completion.userData
                if tag == Self.wakeTag || tag == Self.cancelTag {
                    return
                }
                let fd = Int32(bitPattern: UInt32(truncatingIfNeeded: tag))
                let generation = UInt32(truncatingIfNeeded: tag >> 32)
                let current = state.withLock { state -> Bool in
                    guard let armed = state.inflight[fd], armed.generation == generation else {
                        return false  // replaced, cancelled or closed since: stale
                    }
                    state.inflight.removeValue(forKey: fd)
                    return true
                }
                guard current else {
                    return
                }
                // A negative result is `-errno`: report an error condition, so the parked handlers run and meet it
                // themselves.
                let events = completion.result >= 0 ? UInt32(completion.result) : cUInt32(EPOLLERR)
                ready.append(PolledEvent(fd: fd, events: events))
            }
        }

        func wake() {
            unsafe ring.nop(userData: Self.wakeTag)
            unsafe ring.submitNow()
        }

        private static func tag(_ generation: UInt32, _ fd: Int32) -> UInt64 {
            (UInt64(generation) << 32) | UInt64(UInt32(bitPattern: fd))
        }
    }
#endif
