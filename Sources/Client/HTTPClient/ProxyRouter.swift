//
//  ProxyRouter.swift
//  HTTPClient
//
//  The proxy each origin goes through, decided once per origin from the client's policy and cached:
//  the serializer (absolute-form for `http` through an HTTP proxy) and the pool (how to dial) must
//  agree, and a PAC script should not run per request.
//

internal import HTTPCore
internal import HTTPTransport
internal import Synchronization

#if canImport(CFNetwork)
    internal import Foundation
#endif

/// Chooses, and remembers, the proxy for each origin.
final class ProxyRouter: Sendable {
    private enum Source: Sendable {
        case direct
        case server(ProxyHop, ProxyBypassList)
        case environment(ProxyEnvironment)
        #if canImport(CFNetwork)
            case system(SystemProxySettings?)
        #endif
    }

    private static let maxCachedOrigins = 1_024
    private let source: Source
    private let routes = Mutex<[HTTPOrigin: ProxyHop?]>([:])

    /// A router for `policy`; the environment and system settings default to the process's.
    init(policy: HTTPClientProxyPolicy, environment: ProxyEnvironment? = nil) {
        switch policy {
            case .direct:
                source = .direct
            case .server(let hop, let bypass):
                source = .server(hop, ProxyBypassList(bypass))
            case .environment:
                source = .environment(environment ?? .current())
            case .system:
                #if canImport(CFNetwork)
                    source = .system(SystemProxySettings.current())
                #else
                    source = .environment(environment ?? .current())
                #endif
        }
    }

    #if canImport(CFNetwork)
        /// A router reading `settings` instead of the system's.
        init(systemSettings settings: SystemProxySettings) {
            source = .system(settings)
        }
    #endif

    deinit {
        // No teardown beyond ARC.
    }

    /// Whether every origin goes direct, so no lookup is needed.
    var isDirect: Bool {
        if case .direct = source {
            return true
        }
        return false
    }

    /// The proxy for `origin`, `nil` to go direct.
    func route(for origin: HTTPOrigin) async throws -> ProxyHop? {
        if isDirect {
            return nil
        }
        if let cached = routes.withLock({ $0[origin] }) {
            return cached
        }
        let chosen = try await resolve(origin)
        routes.withLock { cache in
            if cache.count >= Self.maxCachedOrigins {
                cache.removeAll(keepingCapacity: true)
            }
            cache[origin] = chosen
        }
        return chosen
    }

    private func resolve(_ origin: HTTPOrigin) async throws -> ProxyHop? {
        switch source {
            case .direct:
                return nil
            case .server(let hop, let bypass):
                return bypass.excludes(host: origin.host) ? nil : hop
            case .environment(let environment):
                return try environment.route(for: origin)
            #if canImport(CFNetwork)
                case .system(let settings):
                    guard let settings else {
                        return nil
                    }
                    return try await SystemProxy.route(
                        for: origin,
                        settings: settings,
                        fetchScript: Self.fetchScript
                    )
            #endif
        }
    }

    #if canImport(CFNetwork)
        /// Fetches a PAC script: a file, or over a direct connection (never through a proxy).
        @Sendable
        private static func fetchScript(_ url: URL) async throws -> String {
            if url.isFileURL {
                return try String(contentsOf: url, encoding: .utf8)
            }
            var configuration = HTTPClientConfiguration()
            configuration.proxy = .direct
            configuration.requestTimeout = .seconds(10)
            let client = HTTPClient(configuration: configuration)
            defer { Task { await client.shutdown() } }
            let response = try await client.get(url.absoluteString)
            guard response.status.code == 200 else {
                let reason = "proxy auto-configuration \(url): \(response.status.code)"
                throw HTTPClientError.connectFailed(reason)
            }
            return String(decoding: response.body, as: Unicode.UTF8.self)
        }
    #endif
}
