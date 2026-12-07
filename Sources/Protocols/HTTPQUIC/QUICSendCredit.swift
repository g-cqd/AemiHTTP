//
//  QUICSendCredit.swift
//  HTTPQUIC
//
//  RFC 9000 §4.1 and §19.9–§19.11: the credit the peer grants this endpoint.
//

/// Credit the peer granted for sending on one flow, or for opening streams of one type.
public struct QUICSendCredit: Sendable, Equatable {
    /// The peer's current limit; it only ever rises (RFC 9000 §19.9–§19.11).
    public private(set) var limit: UInt64
    /// How much of the limit was used.
    public private(set) var used: UInt64 = 0

    /// Creates credit from the peer's initial limit.
    public init(limit: UInt64) {
        self.limit = limit
    }

    /// What may still be used before the peer raises its limit.
    public var available: UInt64 { limit - used }

    /// Applies a limit the peer advertised; a smaller one than already known is ignored.
    public mutating func raise(to newLimit: UInt64) {
        limit = max(limit, newLimit)
    }

    /// Takes up to `amount` and returns how much was granted.
    public mutating func take(_ amount: UInt64) -> UInt64 {
        let granted = min(amount, available)
        used += granted
        return granted
    }
}
