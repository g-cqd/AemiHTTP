//
//  SystemProxy.swift
//  HTTPClient
//
//  The proxy Apple's system settings choose for an origin, through CFNetwork: the HTTPS, HTTP and
//  SOCKS proxies with their exceptions list, and proxy auto-configuration (PAC), whether the script
//  is in the settings or at a URL. CFNetwork's PAC evaluator understands `PROXY`, `SOCKS` and
//  `DIRECT`; the first usable entry wins.
//

#if canImport(CFNetwork)

    internal import CFNetwork
    internal import Foundation
    internal import HTTPTransport

    /// Proxy choice from Apple's system settings.
    enum SystemProxy {
        /// Fetches a PAC script by URL.
        typealias ScriptFetcher = @Sendable (URL) async throws -> String

        /// The proxy for `origin`, `nil` to go direct.
        static func route(
            for origin: HTTPOrigin,
            settings: SystemProxySettings,
            fetchScript: ScriptFetcher
        ) async throws -> ProxyHop? {
            guard let target = URL(string: "\(origin.scheme)://\(origin.hostHeader)/") else {
                return nil
            }
            let proxies =
                unsafe CFNetworkCopyProxiesForURL(target as CFURL, settings.dictionary)
                .takeRetainedValue() as? [[String: Any]] ?? []
            return try await choose(from: proxies, for: target, fetchScript: fetchScript)
        }

        private static func choose(
            from proxies: [[String: Any]],
            for target: URL,
            fetchScript: ScriptFetcher
        ) async throws -> ProxyHop? {
            for proxy in proxies {
                let type = proxy[kCFProxyTypeKey as String] as? String
                if type == kCFProxyTypeNone as String {
                    return nil
                }
                if type == kCFProxyTypeHTTPS as String || type == kCFProxyTypeHTTP as String,
                    let hop = hop(proxy, kind: .http)
                {
                    return hop
                }
                if type == kCFProxyTypeSOCKS as String, let hop = hop(proxy, kind: .socks5) {
                    return hop
                }
                if let script = try await script(of: proxy, type: type, fetchScript: fetchScript) {
                    let chosen = try evaluate(script, for: target)
                    return try await choose(from: chosen, for: target, fetchScript: fetchScript)
                }
            }
            return nil
        }

        /// The PAC script an auto-configuration entry carries or points at, else `nil`.
        private static func script(
            of proxy: [String: Any],
            type: String?,
            fetchScript: ScriptFetcher
        ) async throws -> String? {
            if type == kCFProxyTypeAutoConfigurationJavaScript as String {
                return proxy[kCFProxyAutoConfigurationJavaScriptKey as String] as? String
            }
            if type == kCFProxyTypeAutoConfigurationURL as String,
                let url = proxy[kCFProxyAutoConfigurationURLKey as String] as? URL
            {
                return try await fetchScript(url)
            }
            return nil
        }

        /// The proxies a PAC script's `FindProxyForURL` returns for `target`.
        static func evaluate(_ script: String, for target: URL) throws -> [[String: Any]] {
            var error: Unmanaged<CFError>?
            guard
                let result = unsafe CFNetworkCopyProxiesForAutoConfigurationScript(
                    script as CFString,
                    target as CFURL,
                    &error
                )
            else {
                let reason = unsafe error.map { unsafe "\($0.takeRetainedValue())" } ?? "no result"
                throw HTTPClientError.connectFailed("proxy auto-configuration failed: \(reason)")
            }
            let proxies = unsafe result.takeRetainedValue() as? [[String: Any]] ?? []
            // A script that only returns proxies CFNetwork cannot express (`SOCKS5`, `HTTPS`)
            // yields nothing: that is a failure, not a direct connection.
            guard !proxies.isEmpty else {
                throw HTTPClientError.connectFailed("proxy auto-configuration chose nothing usable")
            }
            return proxies
        }

        private static func hop(_ proxy: [String: Any], kind: ProxyHop.Kind) -> ProxyHop? {
            guard let host = proxy[kCFProxyHostNameKey as String] as? String,
                let port = proxy[kCFProxyPortNumberKey as String] as? Int,
                let port = UInt16(exactly: port), port > 0
            else {
                return nil
            }
            return ProxyHop(
                kind: kind,
                host: host,
                port: port,
                username: proxy[kCFProxyUsernameKey as String] as? String,
                password: proxy[kCFProxyPasswordKey as String] as? String
            )
        }
    }

#endif
