//
//  ReuseBystanders.swift
//  HTTPTransportTests
//
//  Bounded socket-pair churn for `DescriptorReuseTests`: at most `capacity` pairs open at once,
//  every one read for stray octets and closed before `stop()` returns.
//

#if canImport(Darwin) || canImport(Glibc)

    #if canImport(Darwin)
        internal import Darwin
    #elseif canImport(Glibc)
        internal import Glibc
    #endif

    import Foundation
    import Synchronization

    /// Socket pairs nobody writes to, opened while connections close.
    ///
    /// The numbers they get are the numbers just released, so any octet readable on one of them was
    /// written by a closed connection.
    final class ReuseBystanders: Sendable {
        private struct State {
            var pairs: [(Int32, Int32)] = []
            var stray = 0
            var running = true
            var threadsLeft = 0
        }

        deinit {
            // `stop()` closes every pair before the test returns.
        }

        /// The most pairs open at once; the oldest is read and closed beyond it.
        static let capacity = 64
        private let state = Mutex(State())

        /// Opens and recycles pairs on `threads` threads until ``stop()``.
        func run(threads: Int) {
            #if !canImport(Darwin)
                signal(SIGPIPE, SIG_IGN)
            #endif
            state.withLock { $0.threadsLeft = threads }
            for _ in 0 ..< threads {
                Thread.detachNewThread { [self] in
                    while state.withLock(\.running) { cycle() }
                    state.withLock { $0.threadsLeft -= 1 }
                }
            }
        }

        private func cycle() {
            var fds: [Int32] = [-1, -1]
            guard socketpair(AF_UNIX, BindContractSubject.streamSocketType, 0, &fds) == 0 else {
                usleep(1_000)
                return
            }
            // A stray write into a bystander whose peer already closed would raise SIGPIPE
            // and kill the test process silently; the octets must be counted instead.
            #if canImport(Darwin)
                var on: Int32 = 1
                for descriptor in fds {
                    _ = setsockopt(
                        descriptor,
                        SOL_SOCKET,
                        SO_NOSIGPIPE,
                        &on,
                        socklen_t(MemoryLayout<Int32>.size)
                    )
                }
            #endif
            let evicted = state.withLock { st -> (Int32, Int32)? in
                st.pairs.append((fds[0], fds[1]))
                return st.pairs.count > Self.capacity ? st.pairs.removeFirst() : nil
            }
            if let evicted { retire(evicted) }
        }

        private func retire(_ pair: (Int32, Int32)) {
            var buffer = [UInt8](repeating: 0, count: 65_536)
            var stray = 0
            for descriptor in [pair.0, pair.1] {
                let count = recv(descriptor, &buffer, buffer.count, Int32(MSG_DONTWAIT))
                if count > 0 { stray += count }
                close(descriptor)
            }
            if stray > 0 { state.withLock { $0.stray += stray } }
        }

        /// Stops the threads, closes every pair, and returns the stray octets seen.
        func stop() async -> Int {
            state.withLock { $0.running = false }
            while state.withLock({ $0.threadsLeft > 0 }) {
                try? await Task.sleep(for: .milliseconds(5))
            }
            let remaining = state.withLock { st in
                defer { st.pairs.removeAll() }
                return st.pairs
            }
            for pair in remaining { retire(pair) }
            return state.withLock(\.stray)
        }
    }

#endif
