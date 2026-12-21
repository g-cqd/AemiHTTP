//
//  HTTPConnectionPool.swift
//  HTTPClient
//
//  Per-origin connection pool backed by `AemiRuntime.ShardedMutex` supporting:
//    • HTTP/3 multiplexed connections over QUIC (RFC 9114 + RFC 7838 Alt-Svc discovery).
//    • HTTP/2 multiplexed connections (shared concurrently across up to `peerMaxConcurrentStreams`,
//      discovered via TLS ALPN `"h2"` with single-flight first dial to prevent thundering-herd dials).
//    • HTTP/1.1 keep-alive connections (at most `maxConnectionsPerHost` idle + leased per origin,
//      LIFO warm reuse, idle expiry, FIFO cancellation-safe waiter queue).
//

internal import AemiKernel
internal import HTTPConcurrency
internal import HTTPCore
internal import HTTPTLS
internal import HTTPTransport
internal import Synchronization

/// Per-origin connection pool supporting multiplexed HTTP/3, HTTP/2, and keep-alive HTTP/1.1.
final class HTTPConnectionPool: Sendable {
    struct IdleEntry {
        let connection: HTTPClientConnection
        let since: ContinuousClock.Instant
    }

    struct Waiter {
        let id: UInt64
        let continuation: CheckedContinuation<Void, Never>
    }

    /// What a waiting HTTP/1.1 request is handed when it is woken.
    enum Grant {
        /// A connection, already counted in `leased`: the releaser's lease passes to the waiter.
        case connection(HTTPClientConnection)
        /// A slot under the ceiling, already counted in `leased`, to dial with.
        case dialSlot
        /// Nothing reserved: look again (shutdown, cancellation, an idle connection appeared).
        case retry
    }

    /// A request waiting for an HTTP/1.1 connection or a slot to dial one.
    struct SlotWaiter {
        let id: UInt64
        let continuation: CheckedContinuation<Grant, Never>
    }

    struct OriginState {
        var idle: [IdleEntry] = []
        var leased = 0
        var waiters: [SlotWaiter] = []
        var h2Drivers: [HTTP2ClientDriver] = []
        var h2DialInFlight = false
        var h2DialWaiters: [Waiter] = []
        var h3Drivers: [HTTP3ClientDriver] = []
        var h3DialInFlight = false
        var h3DialWaiters: [Waiter] = []
        /// The HTTP/3 dial carrying on after its first request went over TCP; cancelled at shutdown.
        var h3DialTask: Task<Void, Never>?

        var isEmpty: Bool {
            idle.isEmpty && leased == 0 && waiters.isEmpty && h2Drivers.isEmpty
                && !h2DialInFlight && h2DialWaiters.isEmpty && h3Drivers.isEmpty
                && !h3DialInFlight && h3DialWaiters.isEmpty
        }
    }

    struct ShardState {
        var origins: [HTTPOrigin: OriginState] = [:]
        var lastSweep = ContinuousClock.now
        var nextWaiterID: UInt64 = 0
    }

    private enum AcquireOutcome {
        case reused(HTTPClientConnection, expired: [HTTPClientConnection])
        case dial(expired: [HTTPClientConnection], markedH2Dial: Bool)
        case wait(expired: [HTTPClientConnection])
        case shutDown
    }

    let configuration: HTTPClientConfiguration
    let limits: HTTPLimits
    let taskProvider: any TaskProvider
    let shards = ShardedMutex<ShardState>(shards: 16) { _ in ShardState() }
    let altSvc = Lock<AltSvcCache>(AltSvcCache())
    let isShutDown = Atomic<Bool>(false)
    /// The proxy each origin goes through, shared with the client so requests and dials agree.
    let router: ProxyRouter
    /// Session tickets the portable TLS stack resumes from (RFC 8446 §2.2), per origin.
    let tlsSessionCache = TLSClientSessionCache()

    init(
        configuration: HTTPClientConfiguration,
        limits: HTTPLimits = .default,
        taskProvider: any TaskProvider = LiveTaskProvider(),
        router: ProxyRouter? = nil
    ) {
        self.configuration = configuration
        self.limits = limits
        self.taskProvider = taskProvider
        self.router = router ?? ProxyRouter(policy: configuration.proxy)
    }

    deinit {
        // Call `shutdown()` to deterministically close pooled connections and drivers.
    }

    /// Records any `Alt-Svc` header advertised on an H1/H2 response for future HTTP/3 upgrades (RFC 7838).
    func observeAltSvc(_ headerValue: String, for origin: HTTPOrigin) {
        altSvc.withLock { $0.observe(headerValue: headerValue, for: origin) }
    }

    /// Acquires either a shared multiplexed HTTP/3 or HTTP/2 driver, or an exclusively leased HTTP/1.1 connection.
    func acquire(_ origin: HTTPOrigin) async throws -> PooledConnection {
        guard !isShutDown.load(ordering: .acquiring) else {
            throw HTTPClientError.connectionClosed
        }
        if let h3 = try await tryAcquireHTTP3(origin) {
            return h3
        }
        if let h2 = try await tryAcquireHTTP2(origin) {
            return h2
        }
        let (connection, fresh, promotedH2) = try await leaseOrDial(origin)
        if let driver = promotedH2 {
            return .http2(driver, fresh: true)
        }
        return .http1(connection, fresh: fresh)
    }

    /// Returns an HTTP/1.1 `connection`: handed to a waiting request when there is one, else kept
    /// idle when reusable and under the idle cap, else closed.
    ///
    /// The idle cap bounds connections nobody is waiting for. Closing a reusable connection while a
    /// request waits made that request open, and handshake, a new one: at 64 requests in flight over
    /// the default 16 idle slots, most requests paid a TLS handshake (measured 2026-12-07).
    func release(_ connection: HTTPClientConnection) async {
        let origin = connection.origin
        let reusable = await connection.isReusable
        let now = ContinuousClock.now
        let open = reusable && !isShutDown.load(ordering: .acquiring)
        let (shouldClose, handover) = shards.withLock(forKey: origin) {
            shard -> (Bool, (CheckedContinuation<Grant, Never>, Grant)?) in
            var state = shard.origins[origin, default: OriginState()]
            if open, !state.waiters.isEmpty {
                // The lease passes to the oldest waiter with the connection: no new request can
                // take it in between, so the waiter never dials while a connection was free.
                let waiter = state.waiters.removeFirst()
                shard.origins[origin] = state
                return (false, (waiter.continuation, .connection(connection)))
            }
            var closeConn = true
            if open, state.idle.count < configuration.maxIdleConnectionsPerHost {
                state.idle.append(IdleEntry(connection: connection, since: now))
                closeConn = false
            }
            return (closeConn, finishRelease(&state, origin: origin, in: &shard))
        }
        if shouldClose {
            taskProvider.task { await connection.close() }
        }
        if let (waiter, grant) = handover {
            waiter.resume(returning: grant)
        }
    }

    /// Closes every idle HTTP/1.1 connection and every active HTTP/2 & HTTP/3 driver, refusing further acquires.
    func shutdown() async {
        isShutDown.store(true, ordering: .releasing)
        let dials = shards.withEveryLock { shard in
            shard.origins.values.compactMap(\.h3DialTask)
        }
        for dial in dials.joined() {
            dial.cancel()
        }
        let collected = shards.withEveryLock {
            shard -> (
                [HTTPClientConnection],
                [HTTP2ClientDriver],
                [HTTP3ClientDriver],
                [CheckedContinuation<Void, Never>],
                [CheckedContinuation<Grant, Never>]
            ) in
            let idle = shard.origins.values.flatMap(\.idle).map(\.connection)
            let h2 = shard.origins.values.flatMap(\.h2Drivers)
            let h3 = shard.origins.values.flatMap(\.h3Drivers)
            let dialWaiters =
                shard.origins.values.flatMap(\.h2DialWaiters).map(\.continuation)
                + shard.origins.values.flatMap(\.h3DialWaiters).map(\.continuation)
            let slotWaiters = shard.origins.values.flatMap(\.waiters).map(\.continuation)
            shard.origins.removeAll()
            return (idle, h2, h3, dialWaiters, slotWaiters)
        }
        for (_, _, _, dialWaiters, slotWaiters) in collected {
            for waiter in dialWaiters {
                waiter.resume()
            }
            for waiter in slotWaiters {
                waiter.resume(returning: .retry)
            }
        }
        for (idle, h2, h3, _, _) in collected {
            for connection in idle {
                await connection.close()
            }
            for driver in h2 {
                await driver.close()
            }
            for driver in h3 {
                await driver.close()
            }
        }
    }

    // MARK: - HTTP/1.1 Lease & Slot Management

    private func leaseOrDial(
        _ origin: HTTPOrigin,
        allowH2Promotion: Bool = true
    ) async throws -> (HTTPClientConnection, fresh: Bool, promotedH2: HTTP2ClientDriver?) {
        let ceiling = max(1, configuration.maxConnectionsPerHost)
        while true {
            try Task.checkCancellation()
            switch tryAcquire(origin, ceiling: ceiling, allowH2Promotion: allowH2Promotion) {
                case .shutDown:
                    throw HTTPClientError.connectionClosed
                case .reused(let connection, let expired):
                    closeInBackground(expired)
                    return (connection, false, nil)
                case .dial(let expired, let markedH2Dial):
                    closeInBackground(expired)
                    return try await finishDial(
                        origin: origin,
                        allowH2Promotion: allowH2Promotion,
                        markedH2Dial: markedH2Dial
                    )
                case .wait(let expired):
                    closeInBackground(expired)
                    switch try await waitForSlot(origin, ceiling: ceiling) {
                        case .connection(let connection):
                            return (connection, false, nil)
                        case .dialSlot:
                            return try await finishDial(
                                origin: origin,
                                allowH2Promotion: allowH2Promotion,
                                markedH2Dial: false
                            )
                        case .retry:
                            continue
                    }
            }
        }
    }

    private func tryAcquire(
        _ origin: HTTPOrigin,
        ceiling: Int,
        allowH2Promotion: Bool
    ) -> AcquireOutcome {
        guard !isShutDown.load(ordering: .acquiring) else {
            return .shutDown
        }
        let now = ContinuousClock.now
        return shards.withLock(forKey: origin) { shard -> AcquireOutcome in
            guard !isShutDown.load(ordering: .acquiring) else {
                return .shutDown
            }
            var expired = sweepExpiredOrigins(in: &shard, excluding: origin, at: now)
            var reused: HTTPClientConnection?
            var state = shard.origins[origin, default: OriginState()]
            while reused == nil, let entry = state.idle.popLast() {
                if now - entry.since < configuration.idleTimeout {
                    reused = entry.connection
                }
                else {
                    expired.append(entry.connection)
                }
            }
            let canDial = reused == nil && state.leased < ceiling
            if reused != nil || canDial {
                state.leased += 1
            }
            let markH2Dial =
                canDial && allowH2Promotion && origin.isSecure && offersHTTP2
                && !state.h2DialInFlight
            if markH2Dial {
                state.h2DialInFlight = true
            }
            shard.origins[origin] = state
            if let reused {
                return .reused(reused, expired: expired)
            }
            return canDial
                ? .dial(expired: expired, markedH2Dial: markH2Dial)
                : .wait(expired: expired)
        }
    }

    func nextWaiterID(for origin: HTTPOrigin) -> UInt64 {
        shards.withLock(forKey: origin) { shard in
            shard.nextWaiterID &+= 1
            return shard.nextWaiterID
        }
    }

    /// The configured anchors, else the platform bundle every client in the process shares.
    func trustAnchors() -> TLSTrustAnchors? {
        configuration.trustAnchors ?? TLSTrustAnchors.platform
    }

    private func closeInBackground(_ expired: [HTTPClientConnection]) {
        for connection in expired {
            taskProvider.task { await connection.close() }
        }
    }

    private func sweepExpiredOrigins(
        in shard: inout ShardState,
        excluding current: HTTPOrigin,
        at now: ContinuousClock.Instant
    ) -> [HTTPClientConnection] {
        guard now - shard.lastSweep >= configuration.idleTimeout else {
            return []
        }
        shard.lastSweep = now
        var expired: [HTTPClientConnection] = []
        for key in Array(shard.origins.keys) where key != current {
            guard var other = shard.origins[key] else {
                continue
            }
            let before = other.idle.count
            other.idle.removeAll { entry in
                if now - entry.since >= configuration.idleTimeout {
                    expired.append(entry.connection)
                    return true
                }
                return false
            }
            if other.isEmpty {
                shard.origins.removeValue(forKey: key)
            }
            else if other.idle.count != before {
                shard.origins[key] = other
            }
        }
        return expired
    }
}
