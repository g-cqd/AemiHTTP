internal import HTTPCore

struct AltSvcEntry: Sendable, Equatable {
    let host: String
    let port: UInt16
    let expiresAt: ContinuousClock.Instant
}

/// Parses RFC 7838 `Alt-Svc` header values and tracks per-origin HTTP/3 endpoints + UDP failure cooldowns.
