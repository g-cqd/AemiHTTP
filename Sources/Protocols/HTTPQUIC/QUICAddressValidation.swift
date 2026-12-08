//
//  QUICAddressValidation.swift
//  HTTPQUIC
//
//  RFC 9000 §8.1.2: when a server answers a new client's Initial with a Retry, so the client must
//  prove it receives at its source address before the server keeps any state for it. Retry costs
//  a round trip, so it is off by default and best kept for load or attack.
//

/// When a QUIC server validates a new client's address with a Retry (RFC 9000 §8.1.2).
public enum QUICAddressValidation: Sendable, Equatable {
    /// Never: every acceptable Initial opens a session at once.
    case never
    /// Always: every new client first answers a Retry.
    case always
    /// Once the listener holds more than this many sessions, handshakes included.
    case aboveSessions(Int)

    /// Whether a new client must answer a Retry while the listener holds `sessions` sessions.
    public func requiresRetry(sessions: Int) -> Bool {
        switch self {
            case .never:
                false
            case .always:
                true
            case .aboveSessions(let limit):
                sessions > limit
        }
    }
}
