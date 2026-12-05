//
//  UpstreamHealthSnapshot.swift
//  HTTPProxy
//
//  Read-only diagnostic snapshot of one upstream backend in ``ReverseProxyResponder``, exposed
//  to ``AdminControlPlane`` (Erlang Observer / `recon` analog).
//

/// Live runtime status of a single proxied upstream backend.
public struct UpstreamHealthSnapshot: Codable, Sendable, Equatable {
    /// Upstream URL (`scheme://authority`).
    public let url: String
    /// Currently active in-flight requests to this upstream.
    public let inflight: Int
    /// Consecutive passive transport / 5xx failures since last success.
    public let consecutiveFailures: Int
    /// Whether the upstream is currently marked unhealthy by active health probing.
    public let activeUnhealthy: Bool
    /// Whether the upstream is currently passively ejected by the circuit breaker.
    public let ejected: Bool

    /// Creates an upstream health snapshot.
    public init(
        url: String,
        inflight: Int,
        consecutiveFailures: Int,
        activeUnhealthy: Bool,
        ejected: Bool
    ) {
        self.url = url
        self.inflight = inflight
        self.consecutiveFailures = consecutiveFailures
        self.activeUnhealthy = activeUnhealthy
        self.ejected = ejected
    }
}
