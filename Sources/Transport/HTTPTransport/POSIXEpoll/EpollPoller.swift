//
//  EpollPoller.swift
//  HTTPTransport
//
//  The `epoll(7)` readiness source. This is the code that used to sit inside the event loop, moved as it was: one
//  registration
//  per descriptor carrying a combined mask, `EPOLLONESHOT` for the one-shot semantics, and an `eventfd` registered
//  level-triggered
//  so an off-thread enqueue, close or stop returns a blocked `epoll_wait` at once.
//

#if canImport(Glibc) || canImport(Musl)

    internal import CEpoll
    #if canImport(Glibc)
        internal import Glibc
    #else
        internal import Musl
    #endif
    internal import HTTPCore

    // Safety: `buffer` is touched by the loop thread only (`poll`); every other member is immutable.
    @safe
    final class EpollPoller: ReadinessPoller, @unchecked Sendable {
        private let epfd: Int32
        /// An `eventfd` registered for `EPOLLIN`, written to wake a blocked `epoll_wait` from off-loop.
        private let wakeFD: Int32
        private static let capacity = 256
        private let buffer: UnsafeMutablePointer<epoll_event>

        init() throws(TransportError) {
            // CLOEXEC keeps these fds from leaking across a prefork `exec` (matches POSIXSocket hygiene).
            // Fail loud on syscall failure (fd exhaustion): a `-1` epfd would make every epoll call a
            // silent no-op, leaving the server accepting connections it never serves.
            let fd = epoll_create1(Int32(EPOLL_CLOEXEC))
            guard fd >= 0 else {
                throw TransportError.ioFailed("epoll_create1 failed (errno \(errno))")
            }
            // Through the CEpoll shim: Glibc's modulemap exposes neither <sys/eventfd.h> nor the
            // EFD_* flags on any current toolchain (the same gap as <sys/epoll.h> itself).
            let wake = CEpoll_eventfd(0, CEpoll_eventfd_wakeup_flags())
            guard wake >= 0 else {
                close(fd)
                throw TransportError.ioFailed("eventfd failed (errno \(errno))")
            }
            // Level-triggered EPOLLIN (no EPOLLONESHOT) so the wakeup source stays armed for the loop's life.
            var event = unsafe epoll_event()
            unsafe event.events = cUInt32(EPOLLIN)
            unsafe event.data.fd = wake
            _ = unsafe epoll_ctl(fd, EPOLL_CTL_ADD, wake, &event)
            epfd = fd
            wakeFD = wake
            unsafe buffer = .allocate(capacity: Self.capacity)
        }

        deinit {
            // The descriptors live as long as the loop object, not the loop thread: a registration or wakeup
            // racing the loop's exit must find them valid (never polled again), never a number reused since.
            close(wakeFD)
            close(epfd)
            unsafe buffer.deallocate()
        }

        func arm(_ fd: Int32, mask: UInt32, alreadyRegistered: Bool) -> Bool {
            var event = unsafe epoll_event()
            unsafe event.events = mask
            unsafe event.data.fd = fd
            let operation = alreadyRegistered ? EPOLL_CTL_MOD : EPOLL_CTL_ADD
            return unsafe epoll_ctl(epfd, operation, fd, &event) >= 0
        }

        func disarm(_ fd: Int32) {
            // Remove before close (a closed fd auto-leaves the set, but explicit DEL is race-free).
            _ = epoll_ctl(epfd, EPOLL_CTL_DEL, fd, nil)
        }

        func poll(into ready: inout [PolledEvent], block: Bool) {
            ready.removeAll(keepingCapacity: true)
            let count = unsafe epoll_wait(epfd, buffer, Int32(Self.capacity), block ? -1 : 0)
            guard count > 0 else {
                return
            }
            for index in 0 ..< Int(count) {
                let event = unsafe buffer[index]
                if unsafe event.data.fd == wakeFD {
                    drainWake()  // a bare wakeup: reset the eventfd counter and move on
                    continue
                }
                ready.append(PolledEvent(fd: unsafe event.data.fd, events: unsafe event.events))
            }
        }

        func wake() {
            var one: UInt64 = 1
            _ = withUnsafeBytes(of: &one) { unsafe write(wakeFD, $0.baseAddress, 8) }
        }

        /// Resets the `eventfd` counter after a wakeup (EFD_NONBLOCK, so this never blocks).
        private func drainWake() {
            var counter: UInt64 = 0
            _ = withUnsafeMutableBytes(of: &counter) { unsafe read(wakeFD, $0.baseAddress, 8) }
        }
    }
#endif
