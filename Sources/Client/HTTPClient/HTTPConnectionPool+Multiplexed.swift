//
//  HTTPConnectionPool+Multiplexed.swift
//  HTTPClient
//
//  HTTP/2 ALPN single-flight promotion and driver selection helpers for
//  ``HTTPConnectionPool``.
//

internal import AemiKernel
internal import Contracts
internal import HTTPConcurrency
internal import HTTPCore
internal import HTTPTransport
internal import Synchronization

extension HTTPConnectionPool {
    var offersHTTP2: Bool {
        configuration.preferredProtocols.contains(.http2)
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
            let dialHost = HTTPClientConfiguration.resolveConnectHost(
                host: origin.host,
                port: origin.port,
                overrides: configuration.resolveOverrides
            )
            let connection = try await HTTPClientConnection.open(
                origin: origin,
                tls: HTTPClientTLSSettings(configuration, sessionCache: tlsSessionCache),
                alpnProtocols: offers,
                addressFilter: configuration.connectAddressFilter,
                proxy: try await router.route(for: origin),
                connectHost: dialHost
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
                let (h1Handover, h2Woken) = shards.withLock(forKey: origin) {
                    shard -> (
                        (CheckedContinuation<Grant, Never>, Grant)?,
                        [CheckedContinuation<Void, Never>]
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
                if let (waiter, grant) = h1Handover {
                    waiter.resume(returning: grant)
                }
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

    func insertH2Driver(_ driver: HTTP2ClientDriver, for origin: HTTPOrigin) {
        shards.withLock(forKey: origin) { shard in
            var state = shard.origins[origin, default: OriginState()]
            state.h2Drivers.insert(driver, at: 0)
            shard.origins[origin] = state
        }
    }

    @Proof(.realizes, .tla("HTTP2DriverLifecycle!NoPermanentOriginWedge"))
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
}
