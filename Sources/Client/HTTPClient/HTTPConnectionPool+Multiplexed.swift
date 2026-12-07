//
//  HTTPConnectionPool+Multiplexed.swift
//  HTTPClient
//
//  HTTP/2 ALPN single-flight promotion and HTTP/3 Alt-Svc/QUIC driver selection helpers for
//  ``HTTPConnectionPool``.
//

internal import HTTPConcurrency
internal import HTTPCore
internal import HTTPTransport
internal import Synchronization

extension HTTPConnectionPool {
    var offersHTTP2: Bool {
        configuration.preferredProtocols.contains(.http2)
    }

    var offersHTTP3: Bool {
        configuration.preferredProtocols.contains(.http3)
    }

    var resolvedQUICDialer: (any QUICClientDialer)? {
        if let explicit = configuration.quicDialer {
            return explicit
        }
        #if canImport(Network)
            return NetworkQUICClientDialer()
        #else
            return PortableQUICClientDialer(
                trustAnchors: trustAnchors(), addressFilter: configuration.connectAddressFilter
            )
        #endif
    }

    var alpnOffers: [String] {
        var list: [String] = []
        for proto in configuration.preferredProtocols where proto == .http2 || proto == .http1_1 {
            if !list.contains(proto.rawValue) {
                list.append(proto.rawValue)
            }
        }
        return list.isEmpty ? ["http/1.1"] : list
    }

    func tryAcquireHTTP3(_ origin: HTTPOrigin) async throws -> PooledConnection? {
        guard origin.isSecure, offersHTTP3, let dialer = resolvedQUICDialer else {
            return nil
        }
        if let existingH3 = findReadyH3Driver(for: origin) {
            return .http3(existingH3, fresh: false)
        }
        let h3Only = configuration.preferredProtocols == [.http3]
        let discovered = altSvc.withLock { $0.endpoint(for: origin) }
        guard h3Only || discovered != nil else {
            return nil
        }
        let shouldWaitForH3: Bool = shards.withLock(forKey: origin) { shard in
            var st = shard.origins[origin, default: OriginState()]
            if st.h3DialInFlight {
                return true
            }
            st.h3DialInFlight = true
            shard.origins[origin] = st
            return false
        }
        if shouldWaitForH3 {
            // A dial is in flight: only an HTTP/3-only client has nothing better than waiting.
            guard h3Only else {
                return nil
            }
            try await waitForH3Dial(origin)
            if let existing = findReadyH3Driver(for: origin) {
                return .http3(existing, fresh: false)
            }
            return nil
        }
        let target = (host: discovered?.host ?? origin.host, port: discovered?.port ?? origin.port)
        guard h3Only else {
            startBackgroundH3Dial(origin, dialer: dialer, target: target)
            return await awaitH3Dial(origin, within: configuration.http3FallbackDelay)
        }
        do {
            let driver = try await dialH3(origin, dialer: dialer, target: target)
            wakeH3DialWaiters(for: origin, adding: driver)
            return .http3(driver, fresh: true)
        }
        catch {
            wakeH3DialWaiters(for: origin, adding: nil)
            altSvc.withLock { $0.recordQUICFailure(for: origin) }
            throw error
        }
    }

    /// Dials QUIC to `target` and starts an HTTP/3 driver on it for `origin`.
    private func dialH3(
        _ origin: HTTPOrigin,
        dialer: any QUICClientDialer,
        target: (host: String, port: UInt16)
    ) async throws -> HTTP3ClientDriver {
        let quic = try await dialer.connect(
            host: target.host,
            port: target.port,
            alpnProtocols: ["h3"]
        )
        let driver = HTTP3ClientDriver(origin: origin, quic: quic, limits: limits)
        try await driver.start()
        return driver
    }

    /// Dials HTTP/3 as a pool-owned task bounded by the connect timeout: a driver that arrives late
    /// still serves later requests, a failure marks the Alt-Svc endpoint broken, and shutdown
    /// cancels a dial still running.
    private func startBackgroundH3Dial(
        _ origin: HTTPOrigin,
        dialer: any QUICClientDialer,
        target: (host: String, port: UInt16)
    ) {
        let timeout = configuration.connectTimeout
        let dial = taskProvider.task { [self] in
            do {
                let driver = try await withDeadline(timeout) {
                    try await self.dialH3(origin, dialer: dialer, target: target)
                }
                guard !isShutDown.load(ordering: .acquiring) else {
                    await driver.close()
                    wakeH3DialWaiters(for: origin, adding: nil)
                    return
                }
                wakeH3DialWaiters(for: origin, adding: driver)
            }
            catch {
                wakeH3DialWaiters(for: origin, adding: nil)
                altSvc.withLock { $0.recordQUICFailure(for: origin) }
            }
        }
        shards.withLock(forKey: origin) { shard in
            // A dial that already settled has nothing left to cancel.
            if shard.origins[origin]?.h3DialInFlight == true {
                shard.origins[origin]?.h3DialTask = dial
            }
        }
    }

    /// Waits up to `delay` for the in-flight HTTP/3 dial, returning its driver if it is ready.
    private func awaitH3Dial(
        _ origin: HTTPOrigin,
        within delay: Duration
    ) async -> PooledConnection? {
        await withTaskGroup(of: Void.self) { group in
            group.addTask { try? await self.waitForH3Dial(origin) }
            group.addTask { try? await Task.sleep(for: delay) }
            await group.next()
            group.cancelAll()
        }
        return findReadyH3Driver(for: origin).map { .http3($0, fresh: true) }
    }

    func tryAcquireHTTP2(_ origin: HTTPOrigin) async throws -> PooledConnection? {
        guard origin.isSecure, offersHTTP2 else {
            return nil
        }
        if let existing = findReadyH2Driver(for: origin) {
            return .http2(existing, fresh: false)
        }
        if isH2DialInFlight(for: origin) {
            try await waitForH2Dial(origin)
            if let existing = findReadyH2Driver(for: origin) {
                return .http2(existing, fresh: false)
            }
        }
        return nil
    }

    func finishDial(
        origin: HTTPOrigin,
        allowH2Promotion: Bool,
        markedH2Dial: Bool
    ) async throws -> (HTTPClientConnection, fresh: Bool, promotedH2: HTTP2ClientDriver?) {
        do {
            let offers = (allowH2Promotion && origin.isSecure) ? alpnOffers : ["http/1.1"]
            let connection = try await HTTPClientConnection.open(
                origin: origin,
                tls: HTTPClientTLSSettings(configuration),
                alpnProtocols: offers,
                addressFilter: configuration.connectAddressFilter
            )
            if allowH2Promotion, await connection.negotiatedALPN == "h2" {
                let driver = HTTP2ClientDriver(
                    origin: origin, connection: connection, limits: limits
                )
                do {
                    try await driver.start()
                }
                catch {
                    await driver.close()
                    throw error
                }
                let (h1Woken, h2Woken) = shards.withLock(forKey: origin) {
                    shard -> (
                        CheckedContinuation<Void, Never>?, [CheckedContinuation<Void, Never>]
                    ) in
                    var state = shard.origins[origin, default: OriginState()]
                    state.h2Drivers.append(driver)
                    let dialWaiters = markedH2Dial ? state.h2DialWaiters.map(\.continuation) : []
                    if markedH2Dial {
                        state.h2DialInFlight = false
                        state.h2DialWaiters.removeAll()
                    }
                    let slotWaiter = finishRelease(&state, origin: origin, in: &shard)
                    return (slotWaiter, dialWaiters)
                }
                h1Woken?.resume()
                for waiter in h2Woken {
                    waiter.resume()
                }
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

    private func isH2DialInFlight(for origin: HTTPOrigin) -> Bool {
        shards.withLock(forKey: origin) { $0.origins[origin]?.h2DialInFlight ?? false }
    }

    private func waitForH2Dial(_ origin: HTTPOrigin) async throws {
        let waiterID = nextWaiterID(for: origin)
        await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                let wakeNow = shards.withLock(forKey: origin) { shard -> Bool in
                    if isShutDown.load(ordering: .acquiring) || Task.isCancelled {
                        return true
                    }
                    guard var state = shard.origins[origin], state.h2DialInFlight else {
                        return true
                    }
                    state.h2DialWaiters.append(Waiter(id: waiterID, continuation: continuation))
                    shard.origins[origin] = state
                    return false
                }
                if wakeNow {
                    continuation.resume()
                }
            }
        } onCancel: {
            let cancelled = shards.withLock(forKey: origin) {
                shard -> CheckedContinuation<Void, Never>? in
                guard var state = shard.origins[origin],
                    let index = state.h2DialWaiters.firstIndex(where: { $0.id == waiterID })
                else {
                    return nil
                }
                let entry = state.h2DialWaiters.remove(at: index)
                shard.origins[origin] = state
                return entry.continuation
            }
            cancelled?.resume()
        }
        try Task.checkCancellation()
        guard !isShutDown.load(ordering: .acquiring) else {
            throw HTTPClientError.connectionClosed
        }
    }

    private func findReadyH3Driver(for origin: HTTPOrigin) -> HTTP3ClientDriver? {
        shards.withLock(forKey: origin) { shard in
            guard let drivers = shard.origins[origin]?.h3Drivers, !drivers.isEmpty else {
                return nil
            }
            let (chosen, live) = selectReadyDriverFast(from: drivers)
            if live.count != drivers.count { shard.origins[origin]?.h3Drivers = live }
            return chosen
        }
    }

    private func findReadyH2Driver(for origin: HTTPOrigin) -> HTTP2ClientDriver? {
        shards.withLock(forKey: origin) { shard in
            guard let drivers = shard.origins[origin]?.h2Drivers, !drivers.isEmpty else {
                return nil
            }
            let (chosen, live) = selectReadyDriverFast(from: drivers)
            if live.count != drivers.count { shard.origins[origin]?.h2Drivers = live }
            return chosen
        }
    }

    private func wakeH2DialWaiters(for origin: HTTPOrigin) {
        let waiters = shards.withLock(forKey: origin) {
            shard -> [CheckedContinuation<Void, Never>] in
            guard var state = shard.origins[origin] else {
                return []
            }
            state.h2DialInFlight = false
            let list = state.h2DialWaiters.map(\.continuation)
            state.h2DialWaiters.removeAll()
            shard.origins[origin] = state
            return list
        }
        for waiter in waiters {
            waiter.resume()
        }
    }

    private func waitForH3Dial(_ origin: HTTPOrigin) async throws {
        let waiterID = nextWaiterID(for: origin)
        await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                let wakeNow = shards.withLock(forKey: origin) { shard -> Bool in
                    if isShutDown.load(ordering: .acquiring) || Task.isCancelled {
                        return true
                    }
                    guard var st = shard.origins[origin], st.h3DialInFlight else {
                        return true
                    }
                    st.h3DialWaiters.append(Waiter(id: waiterID, continuation: continuation))
                    shard.origins[origin] = st
                    return false
                }
                if wakeNow { continuation.resume() }
            }
        } onCancel: {
            let cancelled = shards.withLock(forKey: origin) {
                shard -> CheckedContinuation<Void, Never>? in
                guard var st = shard.origins[origin],
                    let idx = st.h3DialWaiters.firstIndex(where: { $0.id == waiterID })
                else {
                    return nil
                }
                let entry = st.h3DialWaiters.remove(at: idx)
                shard.origins[origin] = st
                return entry.continuation
            }
            cancelled?.resume()
        }
        try Task.checkCancellation()
        guard !isShutDown.load(ordering: .acquiring) else {
            throw HTTPClientError.connectionClosed
        }
    }

    private func wakeH3DialWaiters(for origin: HTTPOrigin, adding driver: HTTP3ClientDriver?) {
        let waiters: [Waiter] = shards.withLock(forKey: origin) { shard in
            var st = shard.origins[origin, default: OriginState()]
            if let driver { st.h3Drivers.append(driver) }
            st.h3DialInFlight = false
            st.h3DialTask = nil
            let w = st.h3DialWaiters
            st.h3DialWaiters.removeAll()
            shard.origins[origin] = st
            return w
        }
        for waiter in waiters { waiter.continuation.resume() }
    }
}
