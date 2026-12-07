//
//  TLSClientSessionCache.swift
//  HTTPTLS
//
//  RFC 8446 §2.2 / §4.6.1 — the tickets a client keeps for PSK resumption, per server. A ticket is
//  offered once and removed (§C.4: reuse lets a passive observer correlate connections); expired
//  ones are dropped when met. Bounded per server and in servers, oldest first.
//

internal import Synchronization

/// Session tickets kept by TLS clients for resumption, shared by the connections to a server.
public final class TLSClientSessionCache: Sendable {
    private struct Store {
        var tickets: [String: [TLSClientSessionTicket]] = [:]
        var order: [String] = []
        var resumptions = 0
    }

    private let maxServers: Int
    private let maxTicketsPerServer: Int
    private let now: @Sendable () -> UInt64
    private let store = Mutex(Store())

    /// A cache holding up to `maxTicketsPerServer` tickets for each of up to `maxServers` servers.
    public convenience init(maxServers: Int = 256, maxTicketsPerServer: Int = 4) {
        let base = ContinuousClock.now
        self.init(maxServers: maxServers, maxTicketsPerServer: maxTicketsPerServer) {
            let (seconds, attoseconds) = (ContinuousClock.now - base).components
            let attosecondsPerMillisecond: Int64 = 1_000_000_000_000_000
            return UInt64(max(0, seconds)) * 1_000
                + UInt64(max(0, attoseconds / attosecondsPerMillisecond))
        }
    }

    /// A cache reading time, in milliseconds, from `now`.
    init(maxServers: Int, maxTicketsPerServer: Int, now: @escaping @Sendable () -> UInt64) {
        self.maxServers = max(1, maxServers)
        self.maxTicketsPerServer = max(1, maxTicketsPerServer)
        self.now = now
    }

    deinit {
        // No teardown beyond ARC.
    }

    /// The cache's clock, in milliseconds.
    var milliseconds: UInt64 {
        now()
    }

    /// How many handshakes have resumed from a ticket of this cache.
    public var resumedHandshakes: Int {
        store.withLock(\.resumptions)
    }

    /// Keeps `ticket` for `server`, evicting its oldest ticket, or the oldest server, when full.
    func store(_ ticket: TLSClientSessionTicket, for server: String) {
        store.withLock { store in
            if store.tickets[server] == nil {
                if store.order.count >= maxServers {
                    store.tickets[store.order.removeFirst()] = nil
                }
                store.order.append(server)
            }
            var kept = store.tickets[server, default: []]
            if kept.count >= maxTicketsPerServer {
                kept.removeFirst()
            }
            kept.append(ticket)
            store.tickets[server] = kept
        }
    }

    /// Removes and returns the newest live ticket for `server` that `isUsable` accepts.
    func take(
        for server: String,
        where isUsable: (TLSClientSessionTicket) -> Bool
    ) -> TLSClientSessionTicket? {
        let current = now()
        return store.withLock { store in
            guard var kept = store.tickets[server] else {
                return nil
            }
            kept.removeAll { $0.isExpired(at: current) }
            let chosen = kept.lastIndex(where: isUsable).map { kept.remove(at: $0) }
            store.tickets[server] = kept.isEmpty ? nil : kept
            if kept.isEmpty {
                store.order.removeAll { $0 == server }
            }
            return chosen
        }
    }

    /// Counts a handshake that resumed from one of this cache's tickets.
    func recordResumption() {
        store.withLock { $0.resumptions += 1 }
    }
}
