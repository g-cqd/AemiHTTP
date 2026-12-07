//
//  QUICAckSchedule.swift
//  HTTPQUIC
//
//  RFC 9000 §13.2: when a receiver owes the peer an ACK for 1-RTT packets. An ACK is sent at once
//  after every second ack-eliciting packet and for one that arrives out of order; otherwise it may
//  wait up to max_ack_delay, which lets it ride on the response instead of costing a datagram.
//

/// When the ACK for the application packet number space is due.
public struct QUICAckSchedule: Sendable, Equatable {
    /// How many ack-eliciting packets make an ACK due at once (RFC 9000 §13.2.2).
    public static let packetThreshold = 2

    /// The longest an ACK may wait (the max_ack_delay this endpoint advertised).
    public let maxAckDelay: Duration
    /// When the owed ACK must be sent at the latest; `nil` when none is owed or one is due now.
    public private(set) var deadline: ContinuousClock.Instant?
    private var pending = 0
    private var immediate = false
    private var largestReceivedAt: ContinuousClock.Instant?

    /// Creates a schedule that lets an ACK wait at most `maxAckDelay`.
    public init(maxAckDelay: Duration) {
        self.maxAckDelay = maxAckDelay
    }

    /// Records a packet received at `now`.
    ///
    /// `inOrder` means it was the next number after the largest received; `isLargest` that it is the
    /// largest received so far, which the ACK Delay field is measured from.
    public mutating func received(
        isAckEliciting: Bool,
        inOrder: Bool,
        isLargest: Bool,
        at now: ContinuousClock.Instant
    ) {
        if isLargest { largestReceivedAt = now }
        guard isAckEliciting else {
            return
        }
        pending += 1
        if !inOrder || pending >= Self.packetThreshold {
            immediate = true
        }
        else if deadline == nil {
            deadline = now + maxAckDelay
        }
    }

    /// Whether the owed ACK must be sent at `now`.
    public func isDue(at now: ContinuousClock.Instant) -> Bool {
        immediate || deadline.map { now >= $0 } ?? false
    }

    /// Records that an ACK was sent.
    public mutating func acknowledged() {
        pending = 0
        immediate = false
        deadline = nil
    }

    /// The ACK Delay field for an ACK sent at `now`: microseconds since the largest packet arrived,
    /// scaled down by `2^exponent` (RFC 9000 §19.3, ack_delay_exponent §18.2).
    public func delayField(at now: ContinuousClock.Instant, exponent: UInt64) -> UInt64 {
        guard let largestReceivedAt, now > largestReceivedAt else {
            return 0
        }
        let microseconds = (now - largestReceivedAt) / .microseconds(1)
        return UInt64(max(0, microseconds)) >> exponent
    }
}
