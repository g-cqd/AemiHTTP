//
//  POSIXEpollTransport.swift
//  HTTPTransport
//
//  The Linux mirror of ``POSIXKqueueTransport`` (audit R4) — BSD sockets with hand-rolled `epoll(7)`
//  event loops. It shards across N loops (one dedicated thread each): one non-blocking listening socket
//  is accepted on the first loop, and each accepted connection is assigned **round-robin** to one of the
//  N loops, then accepted, read, served, and written **entirely on that loop's thread** (its serve task
//  is pinned to the loop, a `TaskExecutor`). That keeps median latency at the blocking backbone's level
//  while the bounded thread count keeps the tail tight.
//
//  Gated `#if canImport(Glibc)` (compiles to nothing off Linux); see ``EpollEventLoop``. The pre-R4 loop
//  was verified on Linux; the R4 rewrite needs a Linux CI pass (the macOS suite exercises the kqueue twin).
//
//  Standards: socket()/bind()/listen()/accept() per POSIX.1-2017 (IEEE Std 1003.1-2017); TCP (RFC 9293)
//  over IPv4 (RFC 791) / IPv6 (RFC 4291). Readiness via Linux epoll(7).
//

#if canImport(Glibc) || canImport(Musl)

    #if canImport(Glibc)
        internal import Glibc
    #else
        internal import Musl
    #endif
    internal import AemiKernel
    public import HTTPConcurrency
    internal import Synchronization

    /// The BSD-sockets + hand-rolled `epoll(7)` transport backbone (Linux), sharded across N event loops.
    ///
    /// Mutable state lives in a `Mutex` and the connection counters in `Atomic`s, so the type is
    /// `Sendable`. Accept runs on the first loop; each connection's I/O runs on its assigned loop (R4).
    public final class POSIXEpollTransport: ServerTransport {
        /// The backbone this transport implements — ``TransportBackbone/posixEpoll``, or
        /// ``TransportBackbone/unixDomainSocket`` when configured with a socket path.
        public var backbone: TransportBackbone { configuration.backbone }

        private let configuration: TransportConfiguration
        private let state = Lock<State>(State())
        private let connectionIDs = ConnectionIDAllocator()
        /// Round-robin cursor distributing accepted connections across the loops.
        private let nextLoop = Atomic<Int>(0)
        /// Spawns accept-rearm and shutdown tasks off the event loop via `AemiRuntime.TaskProvider`.
        private let taskProvider: any TaskProvider

        private struct State {
            /// One loop per shard; each is a dedicated thread serving its assigned connections.
            var loops: [EpollEventLoop] = []
            var listenFD: Int32 = -1
            var boundPort: UInt16 = 0
            /// The endpoint `getsockname(2)` reports, `nil` for a UNIX-domain listener.
            var boundEndpoint: BindEndpoint?
            /// Signalled once the listening descriptor is closed.
            ///
            /// Awaited by EVERY ``shutdown()`` caller, not just the one that performs the close —
            /// see ``ListenerCloseLatch``.
            var closeLatch: ListenerCloseLatch?
            var isRunning = false
            /// The connection-stream continuation, finished on ``shutdown()`` so a consumer's `for await`
            /// completes instead of hanging.
            var continuation: AsyncStream<any TransportConnection>.Continuation?
            /// The admission policy applied between `accept(2)` and `yield` (audit F8), ungated until
            /// ``start(admission:)`` installs the server's gate.
            var gate = AcceptGate(admission: nil)
        }

        /// Creates an epoll transport for `configuration`.
        public init(
            configuration: TransportConfiguration,
            taskProvider: any TaskProvider = LiveTaskProvider()
        ) {
            self.configuration = configuration
            self.taskProvider = taskProvider
        }

        deinit {
            // No teardown beyond ARC.
        }

        /// The actual bound port (meaningful after ``start()`` returns).
        public var boundPort: UInt16 {
            state.withLock(\.boundPort)
        }

        /// The local endpoint actually bound (meaningful after ``start()`` returns), or `nil` before
        /// binding.
        ///
        /// Read back from the kernel with `getsockname(2)` at bind time, not derived from the
        /// configuration: `port` `0` means "whichever the OS chose" and `host` may have been a name or a
        /// wildcard, so the realized answer is the only one an operator log or an `Alt-Svc`
        /// advertisement (RFC 7838) can use. `nil` for a ``TransportBackbone/unixDomainSocket``
        /// listener, whose `AF_UNIX` address is a filesystem path with no port to report.
        public var boundEndpoint: BindEndpoint? {
            state.withLock(\.boundEndpoint)
        }

        /// Binds one non-blocking listening socket — TCP, or `AF_UNIX` for the
        /// ``TransportBackbone/unixDomainSocket`` mode — spins up N event loops, and begins accepting
        /// on the first loop (assigning each connection round-robin to a loop).
        public func start(
            admission: ConnectionAdmission?
        ) async throws -> AsyncStream<any TransportConnection> {
            let loopCount = max(
                1,
                configuration.eventLoopCount
                    ?? Self.defaultLoopCount(for: configuration.performanceProfile)
            )
            let listener: (descriptor: Int32, port: UInt16)
            if let inheritedFD = configuration.inheritedListenFD {
                listener = try POSIXFDTransfer.adoptListenSocket(inheritedFD)
            }
            else if configuration.backbone == .unixDomainSocket {
                guard let path = configuration.unixSocketPath else {
                    throw TransportError.bindFailed(
                        "the .unixDomainSocket backbone requires "
                            + "TransportConfiguration.unixSocketPath"
                    )
                }
                listener = (
                    try POSIXSocket.makeUnixListenSocket(
                        path: path, backlog: configuration.backlog
                    ),
                    0  // a UNIX-domain listener has no port
                )
            }
            else {
                listener = try POSIXSocket.makeListenSocket(
                    host: configuration.host,
                    port: configuration.port,
                    nonBlocking: true,
                    reusePort: configuration.reusePort,
                    backlog: configuration.backlog
                )
            }
            var loops: [EpollEventLoop] = []
            loops.reserveCapacity(loopCount)
            let readiness: ReadinessPollerKind =
                configuration.backbone == .ioUring ? .ioUring : .epoll
            for _ in 0 ..< loopCount {
                let loop = try EpollEventLoop(readiness: readiness)
                loop.start()
                loops.append(loop)
            }
            let (stream, continuation) = AsyncStream<any TransportConnection>.makeStream()
            state.withLock {
                $0.loops = loops
                $0.listenFD = listener.descriptor
                $0.boundPort = listener.port
                $0.boundEndpoint = POSIXSocket.readBoundEndpoint(of: listener.descriptor)
                $0.closeLatch = ListenerCloseLatch()
                $0.isRunning = true
                $0.continuation = continuation
                $0.gate = AcceptGate(admission: admission)
            }
            let provider = taskProvider
            continuation.onTermination = { [weak self] _ in
                provider.task { await self?.shutdown() }
            }
            // An immutable snapshot: `loops` is a var (built incrementally above) and the resume
            // closure runs concurrently on the side queue, so capturing the var there is a race smell.
            let acceptLoops = loops
            // Re-arm once the gate's live count falls back to its hysteresis watermark, on the side
            // queue so the `epoll_ctl` registration never occupies an event loop.
            admission?
                .onResume { [weak self] in
                    self?
                        .scheduleAcceptRearm(
                            listenFD: listener.descriptor,
                            acceptLoop: acceptLoops[0],
                            loops: acceptLoops,
                            continuation: continuation
                        )
                }
            armAccept(
                listenFD: listener.descriptor,
                acceptLoop: loops[0],
                loops: loops,
                continuation: continuation
            )
            return stream
        }

        /// Closes the listening socket — **waiting for the close to land** — and stops every event loop.
        ///
        /// Same contract, reasoning and idempotence argument as ``POSIXKqueueTransport/shutdown()``.
        /// This is the column that *found* the defect: the Linux job's `rebind after stop` row failed
        /// `bind(2)` with `EADDRINUSE` (errno 98 here, 48 on Darwin) because `shutdown()` only enqueued
        /// the listening descriptor's close onto the loop thread before returning. The Darwin review had
        /// missed it on what is, structurally, the same code path.
        public func shutdown() async {
            // `closeLatch` is deliberately NOT cleared — see ``POSIXKqueueTransport/shutdown()``.
            let (loops, listenFD, continuation, latch) = state.withLock {
                let loops = $0.loops
                let fd = $0.listenFD
                let cont = $0.continuation
                $0.loops = []
                $0.listenFD = -1
                $0.continuation = nil
                $0.isRunning = false
                return (loops, fd, cont, $0.closeLatch)
            }
            // Finish the connection stream so a consumer's `for await` completes instead of hanging.
            continuation?.finish()
            guard let latch else {
                return  // never started
            }
            if listenFD >= 0 {
                // Close the listener on the loop that watches it, and do not return until it is closed.
                if let acceptLoop = loops.first {
                    acceptLoop.closeDescriptor(listenFD) { latch.signal() }
                }
                else {
                    close(listenFD)
                    latch.signal()
                }
            }
            // Every caller waits here, including the ones that found the descriptor already taken.
            await latch.wait()
            for loop in loops {
                loop.stop()
            }
        }

        // MARK: - Internals

        /// The loop that watches the listening socket, or `nil` once ``shutdown()`` has taken it.
        ///
        /// The shutdown-ordering test seam — see ``POSIXKqueueTransport/acceptLoop``.
        var acceptLoop: EpollEventLoop? {
            state.withLock(\.loops.first)
        }

        /// Auto-sizes the loop count to the online processor count (capped) — one loop per core, the
        /// nginx-style default.
        ///
        /// Override via ``TransportConfiguration/eventLoopCount``.
        private static func defaultLoopCount(for profile: TransportPerformanceProfile) -> Int {
            let online = sysconf(Int32(_SC_NPROCESSORS_ONLN))
            guard online > 0 else {
                return 1
            }
            return profile == .maximumThroughput ? Int(online) : min(Int(online), 16)
        }

        /// Arms one-shot read interest on the listening socket (re-armed after each accept batch).
        private func armAccept(
            listenFD: Int32,
            acceptLoop: EpollEventLoop,
            loops: [EpollEventLoop],
            continuation: AsyncStream<any TransportConnection>.Continuation
        ) {
            acceptLoop.waitReadable(listenFD) { [weak self] in
                self?
                    .acceptPending(
                        listenFD: listenFD,
                        acceptLoop: acceptLoop,
                        loops: loops,
                        continuation: continuation
                    )
            }
        }

        /// Drains every pending connection, charging each against the gate BEFORE it is yielded.
        ///
        /// The connection stream stays `.unbounded` deliberately. `AsyncStream`'s buffering policy
        /// *drops* on overflow, and a dropped connection here is a leaked file descriptor — an
        /// unbounded-loss bug strictly worse than the queue depth it would bound. The bound comes from
        /// admission instead: because a slot is charged before `yield`, the stream's depth can never
        /// exceed the gate's total. Do not "fix" this by adding a dropping policy.
        private func acceptPending(
            listenFD: Int32,
            acceptLoop: EpollEventLoop,
            loops: [EpollEventLoop],
            continuation: AsyncStream<any TransportConnection>.Continuation
        ) {
            let (running, gate) = state.withLock { ($0.isRunning, $0.gate) }
            guard running else {
                return
            }
            // A refused connection is closed here, on the accept loop: it was never registered with
            // any epoll set, so a direct `close(2)` cannot race a readiness handler.
            let closeRefused: (Int32) -> Void = { close($0) }
            // The fairness quantum (PERF-1). Draining until EAGAIN let an accept storm hold this loop
            // in `accept(2)` for as long as the backlog lasted, while the connections it had ALREADY
            // accepted waited behind it. Breaking out re-arms the listener, so nothing is dropped — an
            // un-drained backlog leaves it immediately readable — but live sockets go first.
            var batch = 0
            drain: while batch < ReactorQuantum.acceptBatch {
                batch += 1
                var address = sockaddr_storage()
                var length = socklen_t(MemoryLayout<sockaddr_storage>.size)
                let clientFD = withUnsafeMutablePointer(to: &address) { pointer in
                    unsafe pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        unsafe accept(listenFD, $0, &length)
                    }
                }
                if clientFD < 0 {
                    switch POSIXSocket.classifyAcceptError(errno) {
                        case .retry:
                            continue
                        case .backoff:
                            // fd exhaustion: re-arm after a brief delay on the side queue and return now,
                            // leaving the event loop free to service live connections (audit F-EMFILE).
                            scheduleAcceptBackoff(
                                listenFD: listenFD,
                                acceptLoop: acceptLoop,
                                loops: loops,
                                continuation: continuation
                            )
                            return
                        case .wouldBlock, .stop:
                            break drain  // drained, or the listener was closed
                    }
                }
                let peer =
                    configuration.unixSocketPath.map { TransportAddress(host: $0, port: 0) }
                    ?? POSIXSocket.peerAddress(from: address)
                switch gate.admit(descriptor: clientFD, host: peer.host, close: closeRefused) {
                    case .rejectedContinue:
                        continue  // this peer is over ITS cap; others are not — keep draining
                    case .saturatedStop:
                        // Return WITHOUT re-arming: the EPOLLONESHOT-shaped registration makes "don't
                        // re-arm" the backpressure. The kernel fills the listen(2) backlog and finally
                        // refuses SYNs; the gate re-arms us at its hysteresis watermark.
                        return
                    case .admit(let ticket, let saturated):
                        yieldConnection(
                            clientFD,
                            peer: peer,
                            ticket: ticket,
                            loops: loops,
                            continuation: continuation
                        )
                        if saturated {
                            return  // that was the last slot — same backpressure, no re-arm
                        }
                }
            }
            armAccept(
                listenFD: listenFD, acceptLoop: acceptLoop, loops: loops, continuation: continuation
            )
        }

        /// Configures an admitted descriptor, assigns it a loop, and yields it carrying its slot.
        private func yieldConnection(
            _ clientFD: Int32,
            peer: TransportAddress,
            ticket: AdmissionTicket?,
            loops: [EpollEventLoop],
            continuation: AsyncStream<any TransportConnection>.Continuation
        ) {
            POSIXSocket.setNonBlocking(clientFD)
            // No-op on Linux; the connection suppresses SIGPIPE via send(MSG_NOSIGNAL).
            POSIXSocket.setNoSIGPIPE(clientFD)
            // Disable Nagle — flush small responses now (the p99.9 tail).
            POSIXSocket.setNoDelay(clientFD)
            // Round-robin the connection onto a loop; its I/O and serve task live there for life.
            let serveLoop = loops[
                nextLoop.wrappingAdd(1, ordering: .relaxed).oldValue % loops.count]
            continuation.yield(
                POSIXEpollConnection(
                    id: connectionIDs.next(),
                    descriptor: clientFD,
                    peer: peer,
                    eventLoop: serveLoop,
                    admissionTicket: ticket
                )
            )
        }

        /// Re-arms accept from the gate's hysteresis resume off the event loop via Swift Concurrency.
        private func scheduleAcceptRearm(
            listenFD: Int32,
            acceptLoop: EpollEventLoop,
            loops: [EpollEventLoop],
            continuation: AsyncStream<any TransportConnection>.Continuation
        ) {
            POSIXAcceptScheduling.scheduleRearm(using: taskProvider) { [weak self] in
                guard let self, state.withLock(\.isRunning) else {
                    return
                }
                armAccept(
                    listenFD: listenFD,
                    acceptLoop: acceptLoop,
                    loops: loops,
                    continuation: continuation
                )
            }
        }

        /// Re-arms accept after the fd-exhaustion backoff via `Task.sleep` (no GCD queue).
        private func scheduleAcceptBackoff(
            listenFD: Int32,
            acceptLoop: EpollEventLoop,
            loops: [EpollEventLoop],
            continuation: AsyncStream<any TransportConnection>.Continuation
        ) {
            POSIXAcceptScheduling.scheduleBackoff(using: taskProvider) { [weak self] in
                guard let self, state.withLock(\.isRunning) else {
                    return
                }
                armAccept(
                    listenFD: listenFD,
                    acceptLoop: acceptLoop,
                    loops: loops,
                    continuation: continuation
                )
            }
        }
    }

#endif
