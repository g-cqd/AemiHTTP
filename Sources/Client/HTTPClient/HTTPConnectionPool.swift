//
//  HTTPConnectionPool.swift
//  HTTPClient
//
//  Per-origin connection pool supporting both:
//    • HTTP/2 multiplexed connections (shared concurrently across up to `peerMaxConcurrentStreams`,
//      discovered via TLS ALPN `"h2"` with single-flight first dial to prevent thundering-herd dials).
//    • HTTP/1.1 keep-alive connections (at most `maxConnectionsPerHost` idle + leased per origin,
//      LIFO warm reuse, idle expiry).
//

internal import HTTPCore
internal import HTTPTLS
internal import HTTPTransport

/// A leased handle returned by ``HTTPConnectionPool/acquire(_:)``: either a shared multiplexed
/// HTTP/2 driver or an exclusively leased HTTP/1.1 keep-alive connection.
enum PooledConnection: Sendable {
    case http1(HTTPClientConnection, fresh: Bool)
    case http2(HTTP2ClientDriver, fresh: Bool)
    case http3(HTTP3ClientDriver, fresh: Bool)
}

/// Per-origin connection pool supporting multiplexed HTTP/2 and keep-alive HTTP/1.1.
actor HTTPConnectionPool {
    private struct IdleEntry {
        let connection: HTTPClientConnection
        let since: ContinuousClock.Instant
    }

    private struct OriginState {
        var idle: [IdleEntry] = []
        var leased = 0
        var waiters: [CheckedContinuation<Void, Never>] = []
        var h2Drivers: [HTTP2ClientDriver] = []
        var h2DialInFlight = false
        var h2DialWaiters: [CheckedContinuation<Void, Never>] = []
        var h3Drivers: [HTTP3ClientDriver] = []
    }

    private let configuration: HTTPClientConfiguration
    private let limits: HTTPLimits
    private var origins: [HTTPOrigin: OriginState] = [:]
    private var altSvc = AltSvcCache()
    private var lastGlobalSweep = ContinuousClock.now
    private var anchors: TLSTrustAnchors?
    private var anchorsLoaded = false
    private var isShutDown = false

    init(configuration: HTTPClientConfiguration, limits: HTTPLimits = .default) {
        self.configuration = configuration
        self.limits = limits
        self.anchors = configuration.trustAnchors
        self.anchorsLoaded = configuration.trustAnchors != nil
    }

    private var offersHTTP2: Bool {
        configuration.preferredProtocols.contains(.http2)
    }

    private var offersHTTP3: Bool {
        configuration.preferredProtocols.contains(.http3)
    }

    private var resolvedQUICDialer: (any QUICClientDialer)? {
        if let explicit = configuration.quicDialer { return explicit }
        #if canImport(Network)
            return NetworkQUICClientDialer()
        #else
            return nil
        #endif
    }

    /// Records any `Alt-Svc` header advertised on an H1/H2 response for future HTTP/3 upgrades (RFC 7838).
    func observeAltSvc(_ headerValue: String, for origin: HTTPOrigin) {
        altSvc.observe(headerValue: headerValue, for: origin)
    }

    private var alpnOffers: [String] {
        var list: [String] = []
        for proto in configuration.preferredProtocols where proto == .http2 || proto == .http1_1 {
            if !list.contains(proto.rawValue) { list.append(proto.rawValue) }
        }
        return list.isEmpty ? ["http/1.1"] : list
    }

    /// Acquires either a shared multiplexed HTTP/2 driver or an exclusively leased HTTP/1.1 connection.
    func acquire(_ origin: HTTPOrigin) async throws -> PooledConnection {
        guard !isShutDown else { throw HTTPClientError.connectionClosed }

        if origin.isSecure, offersHTTP3, let dialer = resolvedQUICDialer {
            if let existingH3 = await findReadyH3Driver(for: origin) {
                return .http3(existingH3, fresh: false)
            }
            let h3Only = configuration.preferredProtocols == [.http3]
            let discovered = altSvc.endpoint(for: origin)
            if h3Only || discovered != nil {
                let targetHost = discovered?.host ?? origin.host
                let targetPort = discovered?.port ?? origin.port
                do {
                    let quic = try await dialer.connect(
                        host: targetHost,
                        port: targetPort,
                        alpnProtocols: ["h3"]
                    )
                    let driver = HTTP3ClientDriver(origin: origin, quic: quic, limits: limits)
                    try await driver.start()
                    origins[origin, default: OriginState()].h3Drivers.append(driver)
                    return .http3(driver, fresh: true)
                }
                catch {
                    altSvc.recordQUICFailure(for: origin)
                    if h3Only { throw error }
                    // Fall back transparently to HTTP/2 / HTTP/1.1 when UDP/QUIC fails.
                }
            }
        }

        if origin.isSecure, offersHTTP2 {
            // 1. Reuse an existing open HTTP/2 driver if one has stream capacity.
            if let existing = await findReadyH2Driver(for: origin) {
                return .http2(existing, fresh: false)
            }
            // 2. If another task is already performing the first ALPN dial for this origin, wait once
            //    so 20 cold concurrent requests coalesce onto one HTTP/2 connection instead of dialing 20 sockets.
            if origins[origin]?.h2DialInFlight == true {
                await withCheckedContinuation { continuation in
                    origins[origin, default: OriginState()].h2DialWaiters.append(continuation)
                }
                try Task.checkCancellation()
                guard !isShutDown else { throw HTTPClientError.connectionClosed }
                if let existing = await findReadyH2Driver(for: origin) {
                    return .http2(existing, fresh: false)
                }
            }
        }

        // 3. Fall through to lease an idle HTTP/1.1 connection or dial a new TCP+TLS connection.
        let (connection, fresh, promotedH2) = try await leaseOrDial(origin)
        if let driver = promotedH2 {
            return .http2(driver, fresh: true)
        }
        return .http1(connection, fresh: fresh)
    }

    /// Leases an HTTP/1.1 connection directly (for callers requiring exclusive HTTP/1.1).
    func lease(_ origin: HTTPOrigin) async throws -> (HTTPClientConnection, fresh: Bool) {
        let (conn, fresh, _) = try await leaseOrDial(origin, allowH2Promotion: false)
        return (conn, fresh)
    }

    private func leaseOrDial(
        _ origin: HTTPOrigin,
        allowH2Promotion: Bool = true
    ) async throws -> (HTTPClientConnection, fresh: Bool, promotedH2: HTTP2ClientDriver?) {
        guard !isShutDown else {
            throw HTTPClientError.connectionClosed
        }
        let ceiling = max(1, configuration.maxConnectionsPerHost)
        while true {
            let now = ContinuousClock.now
            let expired = sweepExpiredOrigins(excluding: origin, at: now)
            var reused: HTTPClientConnection?
            var state = origins[origin, default: OriginState()]
            while reused == nil, let entry = state.idle.popLast() {
                if now - entry.since < configuration.idleTimeout {
                    reused = entry.connection
                }
                else {
                    // expired handled below
                    Task { await entry.connection.close() }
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
            origins[origin] = state
            for connection in expired {
                Task { await connection.close() }
            }
            if let reused {
                return (reused, false, nil)
            }
            if canDial {
                return try await finishDial(
                    origin: origin,
                    allowH2Promotion: allowH2Promotion,
                    markedH2Dial: markH2Dial
                )
            }
            await withCheckedContinuation { continuation in
                origins[origin, default: OriginState()].waiters.append(continuation)
            }
            try Task.checkCancellation()
            guard !isShutDown else {
                throw HTTPClientError.connectionClosed
            }
        }
    }

    private func finishDial(
        origin: HTTPOrigin,
        allowH2Promotion: Bool,
        markedH2Dial: Bool
    ) async throws -> (HTTPClientConnection, fresh: Bool, promotedH2: HTTP2ClientDriver?) {
        do {
            let anchors = origin.isSecure ? trustAnchors() : nil
            let offers = (allowH2Promotion && origin.isSecure) ? alpnOffers : ["http/1.1"]
            let connection = try await HTTPClientConnection.open(
                origin: origin,
                anchors: anchors,
                alpnProtocols: offers,
                addressFilter: configuration.connectAddressFilter
            )
            if allowH2Promotion, await connection.negotiatedALPN == "h2" {
                let driver = HTTP2ClientDriver(
                    origin: origin, connection: connection, limits: limits)
                do {
                    try await driver.start()
                }
                catch {
                    await driver.close()
                    throw error
                }
                // HTTP/2 driver is shared (not an exclusive HTTP/1.1 lease) — register & wake coalesced waiters.
                releaseSlot(origin)
                var state = origins[origin, default: OriginState()]
                state.h2Drivers.append(driver)
                let waiters = markedH2Dial ? state.h2DialWaiters : []
                if markedH2Dial {
                    state.h2DialInFlight = false
                    state.h2DialWaiters.removeAll()
                }
                origins[origin] = state
                for waiter in waiters { waiter.resume() }
                return (connection, true, driver)
            }
            if markedH2Dial {
                wakeH2DialWaiters(for: origin)
            }
            return (connection, true, nil)
        }
        catch {
            if markedH2Dial {
                wakeH2DialWaiters(for: origin)
            }
            releaseSlot(origin)
            throw error
        }
    }

    private func findReadyH3Driver(for origin: HTTPOrigin) async -> HTTP3ClientDriver? {
        guard let drivers = origins[origin]?.h3Drivers, !drivers.isEmpty else { return nil }
        var live: [HTTP3ClientDriver] = []
        var chosen: HTTP3ClientDriver?
        for driver in drivers {
            if await driver.canOpenStream {
                live.append(driver)
                if chosen == nil { chosen = driver }
            }
            else if await driver.activeStreams > 0 {
                live.append(driver)
            }
        }
        origins[origin]?.h3Drivers = live
        return chosen
    }

    private func findReadyH2Driver(for origin: HTTPOrigin) async -> HTTP2ClientDriver? {
        guard let drivers = origins[origin]?.h2Drivers, !drivers.isEmpty else { return nil }
        var live: [HTTP2ClientDriver] = []
        var chosen: HTTP2ClientDriver?
        for driver in drivers {
            if await driver.canOpenStream {
                live.append(driver)
                if chosen == nil { chosen = driver }
            }
            else if await driver.activeStreams > 0 {
                live.append(driver)
            }
        }
        origins[origin]?.h2Drivers = live
        return chosen
    }

    private func wakeH2DialWaiters(for origin: HTTPOrigin) {
        guard var state = origins[origin] else { return }
        state.h2DialInFlight = false
        let waiters = state.h2DialWaiters
        state.h2DialWaiters.removeAll()
        origins[origin] = state
        for waiter in waiters { waiter.resume() }
    }

    /// Returns an HTTP/1.1 `connection`: kept idle when reusable and under the idle cap, else closed.
    func release(_ connection: HTTPClientConnection) async {
        let origin = connection.origin
        let reusable = await connection.isReusable
        if reusable, !isShutDown,
            origins[origin, default: OriginState()].idle.count
                < configuration.maxIdleConnectionsPerHost
        {
            origins[origin, default: OriginState()].idle
                .append(
                    IdleEntry(connection: connection, since: ContinuousClock.now)
                )
        }
        else {
            Task { await connection.close() }
        }
        releaseSlot(origin)
    }

    /// Closes every idle HTTP/1.1 connection and every active HTTP/2 driver, refusing further acquires.
    func shutdown() async {
        isShutDown = true
        let idle = origins.values.flatMap(\.idle).map(\.connection)
        let h2 = origins.values.flatMap(\.h2Drivers)
        let h3 = origins.values.flatMap(\.h3Drivers)
        let waiters = origins.values.flatMap(\.waiters)
        let h2Waiters = origins.values.flatMap(\.h2DialWaiters)
        origins.removeAll()
        for waiter in waiters { waiter.resume() }
        for waiter in h2Waiters { waiter.resume() }
        for connection in idle { await connection.close() }
        for driver in h2 { await driver.close() }
        for driver in h3 { await driver.close() }
    }

    private func releaseSlot(_ origin: HTTPOrigin) {
        guard var state = origins[origin] else {
            return
        }
        state.leased = max(0, state.leased - 1)
        if !state.waiters.isEmpty {
            state.waiters.removeFirst().resume()
        }
        origins[origin] = state
    }

    private func sweepExpiredOrigins(
        excluding current: HTTPOrigin, at now: ContinuousClock.Instant
    ) -> [HTTPClientConnection] {
        guard now - lastGlobalSweep >= configuration.idleTimeout else {
            return []
        }
        lastGlobalSweep = now
        var expired: [HTTPClientConnection] = []
        for key in Array(origins.keys) where key != current {
            guard var other = origins[key] else {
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
            if other.idle.isEmpty, other.leased == 0, other.waiters.isEmpty, other.h2Drivers.isEmpty
            {
                origins.removeValue(forKey: key)
            }
            else if other.idle.count != before {
                origins[key] = other
            }
        }
        return expired
    }

    private func trustAnchors() -> TLSTrustAnchors? {
        if !anchorsLoaded {
            anchors = TLSTrustAnchors.systemBundle()
            anchorsLoaded = true
        }
        return anchors
    }
}
