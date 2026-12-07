//
//  QUICAmplificationLimit.swift
//  HTTPQUIC
//
//  RFC 9000 §8.1: until a client's address is validated, a server sends at most three times the
//  bytes it received from that address, so a spoofed source cannot turn it into an amplifier.
//  Datagrams over the limit wait, in order, for more bytes from the client or for validation,
//  instead of being dropped: a large certificate flight still completes once the client answers.
//

/// The amplification limit of one server connection, with the datagrams it holds back.
public struct QUICAmplificationLimit: Sendable {
    /// How many times the received bytes may be sent before validation.
    public static let factor = 3
    /// The most datagrams held back; a handshake flight needs a handful.
    public static let maximumQueued = 32

    /// Bytes received from the address, discarded datagrams included (§8.1).
    public private(set) var receivedBytes = 0
    /// Bytes sent to the address.
    public private(set) var sentBytes = 0
    /// Whether the address was validated, which lifts the limit.
    public private(set) var isValidated = false
    private var queued: [[UInt8]] = []

    /// Creates the limit of a connection that has neither received nor sent.
    public init() {
        // Nothing received or sent yet.
    }

    /// How many datagrams are held back.
    public var queuedCount: Int { queued.count }

    /// Records `count` bytes received from the address.
    public mutating func received(_ count: Int) {
        receivedBytes += count
    }

    /// Offers `datagram` for sending; returns what may leave now, in order.
    public mutating func send(_ datagram: [UInt8]) -> [[UInt8]] {
        guard queued.count < Self.maximumQueued else {
            return []
        }
        queued.append(datagram)
        return release()
    }

    /// Returns the held-back datagrams that the limit now allows, in order.
    public mutating func release() -> [[UInt8]] {
        var ready: [[UInt8]] = []
        while let next = queued.first,
            isValidated || sentBytes + next.count <= Self.factor * receivedBytes
        {
            queued.removeFirst()
            sentBytes += next.count
            ready.append(next)
        }
        return ready
    }

    /// Marks the address validated and returns everything held back.
    public mutating func validate() -> [[UInt8]] {
        isValidated = true
        return release()
    }
}
