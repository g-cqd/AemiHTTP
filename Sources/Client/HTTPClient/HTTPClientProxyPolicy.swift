//
//  HTTPClientProxyPolicy.swift
//  HTTPClient
//
//  Where an HTTPClient's connections go: straight to the origin, or through a proxy chosen per
//  origin (ADR 0013).
//

public import HTTPTransport

/// How an ``HTTPClient`` chooses a proxy for each origin.
public enum HTTPClientProxyPolicy: Sendable {
    /// Every connection goes straight to the origin, whatever the system or environment says.
    case direct
    /// Every connection goes through `proxy`, except to hosts `bypass` names (``ProxyBypassList``
    /// syntax: `*`, host names that also match their subdomains, IP literals, CIDR prefixes).
    case server(ProxyHop, bypass: [String] = [])
    /// The proxy curl would use, from `https_proxy`, `http_proxy`, `all_proxy` and `no_proxy`
    /// (upper case too, except `HTTP_PROXY`), read when the client is created.
    case environment
    /// The system's proxy settings: on Apple platforms its HTTPS, HTTP and SOCKS proxies, their
    /// exceptions, and proxy auto-configuration; elsewhere ``environment``.
    case system
}
