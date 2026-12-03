//
//  LoadBalancerPolicy.swift
//  HTTPProxy
//
//  Upstream selection strategies for ``ReverseProxyResponder``, including Power-of-Two-Choices
//  least-inflight (Mitzenmacher 2001) with passive outlier ejection on consecutive backend failures.
//

/// Selects which healthy upstream receives each forwarded request.
public enum LoadBalancerPolicy: Sendable, Equatable {
    /// Strict round-robin across healthy upstreams.
    case roundRobin
    /// Power-of-Two-Choices (P2C) least-inflight: samples two healthy candidates and routes to the
    /// one with fewer active in-flight requests, preventing tail-latency pile-ups under uneven load.
    case powerOfTwoChoices
}
