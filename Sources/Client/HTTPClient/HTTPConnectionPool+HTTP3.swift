//
//  HTTPConnectionPool+HTTP3.swift
//  HTTPClient
//
//  HTTP/3 for ``HTTPConnectionPool``: Alt-Svc discovery, the QUIC dial (in the background, behind
//  a fallback delay, unless HTTP/3 is the only protocol) and the per-origin HTTP/3 drivers.
//

internal import AemiKernel
internal import HTTPConcurrency
internal import HTTPCore
internal import HTTPTLS
internal import HTTPTransport
internal import Synchronization

extension HTTPConnectionPool {
    var offersHTTP3: Bool {
        configuration.preferredProtocols.contains(.http3)
    }

    /// The QUIC dialer, and whether it enforces ``HTTPClientConfiguration/connectAddressFilter``:
    /// only the portable dialer built here does, since Network.framework resolves for itself and
    /// a dialer the caller supplies was not given the filter.
    var resolvedQUICDialer: (dialer: any QUICClientDialer, enforcesAddressFilter: Bool) {
        if let explicit = configuration.quicDialer {
            if configuration.postQuantumOnly, let portable = explicit as? PortableQUICClientDialer,
                !portable.postQuantumOnly
            {
                let strict = PortableQUICClientDialer(
                    trustAnchors: portable.trustAnchors,
                    handshakeTimeout: portable.handshakeTimeout,
                    addressFilter: portable.addressFilter,
                    postQuantumOnly: true
                )
                return (strict, false)
            }
            return (explicit, false)
        }
        // ADR 0019: default to PortableQUICClientDialer on all platforms (enforces
        // connectAddressFilter, supports postQuantumOnly/X25519MLKEM768, 1.64-1.74x faster than
        // NetworkQUICClientDialer). Callers can still opt into NetworkQUICClientDialer explicitly.
        let dialer = PortableQUICClientDialer(
            trustAnchors: trustAnchors(),
            addressFilter: configuration.connectAddressFilter,
            postQuantumOnly: configuration.postQuantumOnly,
            resolveOverrides: configuration.resolveOverrides
        )
        return (dialer, true)
    }

    func tryAcquireHTTP3(_ origin: HTTPOrigin) async throws -> PooledConnection? {
        guard origin.isSecure, offersHTTP3 else {
            return nil
        }
        if let existingH3 = findReadyH3Driver(for: origin) {
            return .http3(existingH3, fresh: false)
        }
        let h3Only = configuration.preferredProtocols == [.http3]
        let (dialer, enforcesAddressFilter) = resolvedQUICDialer
        #if canImport(Network)
            if configuration.postQuantumOnly, dialer is NetworkQUICClientDialer {
                throw HTTPClientError.tlsFailed(
                    "postQuantumOnly over HTTP/3 requires PortableQUICClientDialer; "
                        + "Network.framework does not expose key-exchange group selection"
                )
            }
        #endif
        let refusal = try await http3Refusal(origin, enforcesAddressFilter: enforcesAddressFilter)
        if let refusal {
            guard h3Only else {
                return nil
            }
            let reason = "\(origin): \(refusal), and HTTP/3 is the only protocol"
            throw HTTPClientError.connectFailed(reason)
        }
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

    /// Why `origin` cannot use HTTP/3 here, or `nil` when it can: QUIC cannot go through an HTTP
    /// CONNECT or SOCKS5 proxy, and an address the filter refuses must not be reachable over UDP.
    private func http3Refusal(
        _ origin: HTTPOrigin,
        enforcesAddressFilter: Bool
    ) async throws -> String? {
        if try await router.route(for: origin) != nil {
            return "HTTP/3 cannot go through a proxy"
        }
        if configuration.connectAddressFilter != nil, !enforcesAddressFilter {
            return "its QUIC dialer cannot enforce the address filter"
        }
        return nil
    }

    /// Dials QUIC to `target` and starts an HTTP/3 driver on it for `origin`.
    private func dialH3(
        _ origin: HTTPOrigin,
        dialer: any QUICClientDialer,
        target: (host: String, port: UInt16)
    ) async throws -> HTTP3ClientDriver {
        let quic: any QUICConnection
        do {
            quic = try await dialer.connect(
                host: target.host,
                port: target.port,
                alpnProtocols: ["h3"]
            )
        }
        catch let error as CancellationError {
            throw error
        }
        catch TransportError.tlsHandshakeFailed(let reason) {
            throw HTTPClientError.tlsFailed("\(origin.host) over QUIC: \(reason)")
        }
        catch TransportError.tlsConfigurationFailed(let reason) {
            throw HTTPClientError.tlsFailed("\(origin.host) over QUIC: \(reason)")
        }
        catch TransportError.unsupported(let reason) {
            throw HTTPClientError.tlsFailed("\(origin.host) over QUIC: \(reason)")
        }
        catch let error as HTTPClientError {
            throw error
        }
        catch {
            throw HTTPClientError.connectFailed("\(origin) over QUIC: \(error)")
        }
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
