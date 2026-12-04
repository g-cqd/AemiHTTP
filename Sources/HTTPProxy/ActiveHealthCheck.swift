//
//  ActiveHealthCheck.swift
//  HTTPProxy
//
//  Configuration for periodic active HTTP health probing on ``ReverseProxyResponder``.
//

/// Configuration for active background upstream health probes.
public struct ActiveHealthCheck: Sendable, Equatable {
    /// Request path probed on each upstream (e.g. `"/healthz"` or `"/readyz"`).
    public var path: String
    /// Delay between consecutive probe sweeps.
    public var interval: Duration
    /// Per-probe request timeout.
    public var timeout: Duration

    /// Creates an active health check configuration.
    public init(
        path: String = "/healthz",
        interval: Duration = .seconds(10),
        timeout: Duration = .seconds(3)
    ) {
        self.path = path.hasPrefix("/") ? path : "/" + path
        self.interval = interval
        self.timeout = timeout
    }
}
