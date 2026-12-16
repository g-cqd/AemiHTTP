//
//  ProxyEnvironment.swift
//  HTTPClient
//
//  The proxy curl would choose from the environment: `https_proxy` for `https`, `http_proxy` for
//  `http` (lower case only: `HTTP_PROXY` can be set by a CGI request header, "httpoxy"), then
//  `all_proxy`; `no_proxy` lists the hosts that go direct. Lower case wins over upper case.
//

internal import HTTPTransport

#if canImport(Darwin)
    internal import Darwin
#elseif canImport(Glibc)
    internal import Glibc
#elseif canImport(Musl)
    internal import Musl
#endif

/// Proxy choice from curl's environment variables.
struct ProxyEnvironment: Sendable {
    /// The variables that matter, as read.
    let variables: [String: String]

    static let names = [
        "https_proxy", "HTTPS_PROXY", "http_proxy", "all_proxy", "ALL_PROXY", "no_proxy", "NO_PROXY"
    ]

    /// The current process environment.
    static func current() -> Self {
        var variables: [String: String] = [:]
        for name in names {
            if let value = unsafe getenv(name) {
                variables[name] = unsafe String(cString: value)
            }
        }
        return Self(variables: variables)
    }

    /// The proxy for `origin`, `nil` to go direct; throws for a proxy that cannot be used.
    func route(for origin: HTTPOrigin) throws(HTTPClientError) -> ProxyHop? {
        let bypass = ProxyBypassList(list: value("no_proxy", "NO_PROXY") ?? "")
        guard !bypass.excludes(host: origin.host) else {
            return nil
        }
        let specific = origin.isSecure ? value("https_proxy", "HTTPS_PROXY") : value("http_proxy")
        guard let text = specific ?? value("all_proxy", "ALL_PROXY") else {
            return nil
        }
        guard let hop = ProxyHop(proxyURL: text) else {
            throw HTTPClientError.connectFailed("unsupported proxy in the environment: \(text)")
        }
        return hop
    }

    /// The first of `names` that is set and not empty.
    private func value(_ names: String...) -> String? {
        names.lazy.compactMap { variables[$0] }.first { !$0.trimmingASCIIWhitespace().isEmpty }
    }
}
