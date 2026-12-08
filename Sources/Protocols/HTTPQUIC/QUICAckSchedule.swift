//
//  QUICAckSchedule.swift
//  HTTPQUIC
//
//  RFC 9000 §13.2: when a receiver owes the peer an ACK for 1-RTT packets. An ACK is sent at once
//  after every second ack-eliciting packet, and for an ack-eliciting packet below the largest one
//  received or after a gap since it (§13.2.1); otherwise it may wait up to max_ack_delay, which
//  lets it ride on the response instead of costing a datagram.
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
    private var largestAckEliciting: UInt64?

    /// Creates a schedule that lets an ACK wait at most `maxAckDelay`.
    public init(maxAckDelay: Duration) {
        self.maxAckDelay = maxAckDelay
    }

    /// Records packet `number`, already inserted in `received`, arriving at `now`.
    ///
    /// `isLargest` means it is the largest packet received so far, which the ACK Delay field is
    /// measured from.
    public mutating func received(
        _ number: UInt64,
        isAckEliciting: Bool,
        isLargest: Bool,
        received: QUICReceivedPackets,
        at now: ContinuousClock.Instant
    ) {
        if isLargest { largestReceivedAt = now }
        guard isAckEliciting else {
            return
        }
        pending += 1
        if isOutOfOrder(number, received: received) || pending >= Self.packetThreshold {
            immediate = true
        }
        else if deadline == nil {
            deadline = now + maxAckDelay
        }
        largestAckEliciting = max(largestAckEliciting ?? number, number)
    }

    /// §13.2.1: below the largest ack-eliciting packet, or past it with a packet missing between.
    private func isOutOfOrder(_ number: UInt64, received: QUICReceivedPackets) -> Bool {
        guard let largest = largestAckEliciting else {
            return false
        }
        guard number > largest else {
            return true
        }
        return number > largest + 1 && !received.containsAll(largest + 1 ... number - 1)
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
