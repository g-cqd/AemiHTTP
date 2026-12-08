//
//  QUICReceivedPackets.swift
//  HTTPQUIC
//
//  The packet numbers received in one packet number space, as ranges: what an ACK frame reports
//  (RFC 9000 §13.2, §19.3) and what tells a duplicate apart (§12.3). Bounded: once more than
//  `maximumRanges` gaps exist, the oldest ranges are forgotten and anything below what is still
//  tracked is treated as already received, which RFC 9000 §12.3 permits.
//

/// Received packet numbers of one space, kept as disjoint ranges, newest first.
public struct QUICReceivedPackets: Sendable, Equatable {
    /// The most ranges kept; also the most an ACK frame carries.
    public static let maximumRanges = 32

    /// Disjoint ranges, sorted from the highest packet numbers down.
    private var ranges: [ClosedRange<UInt64>] = []
    /// Below this, packet numbers are treated as received (the forgotten past).
    private var floor: UInt64 = 0

    /// Creates an empty record.
    public init() {
        // Nothing received yet.
    }

    /// The largest packet number received.
    public var largest: UInt64? { ranges.first?.upperBound }

    /// Records packet number `number`; returns `false` when it was already received.
    public mutating func insert(_ number: UInt64) -> Bool {
        guard number >= floor else {
            return false
        }
        // Find the first range whose lower bound is at or below `number`.
        var index = 0
        while index < ranges.count, ranges[index].lowerBound > number {
            index += 1
        }
        if index < ranges.count, ranges[index].contains(number) {
            return false
        }
        let joinsAbove = index > 0 && ranges[index - 1].lowerBound == number + 1
        let joinsBelow = index < ranges.count && ranges[index].upperBound + 1 == number
        switch (joinsAbove, joinsBelow) {
            case (true, true):
                ranges[index - 1] = ranges[index].lowerBound ... ranges[index - 1].upperBound
                ranges.remove(at: index)
            case (true, false):
                ranges[index - 1] = number ... ranges[index - 1].upperBound
            case (false, true):
                ranges[index] = ranges[index].lowerBound ... number
            case (false, false):
                ranges.insert(number ... number, at: index)
        }
        if ranges.count > Self.maximumRanges {
            ranges.removeLast(ranges.count - Self.maximumRanges)
            floor = ranges[ranges.count - 1].lowerBound
        }
        return true
    }

    /// Whether every packet number in `range` was received (numbers below what is still tracked
    /// count as received).
    public func containsAll(_ range: ClosedRange<UInt64>) -> Bool {
        guard range.upperBound >= floor else {
            return true
        }
        let lower = max(range.lowerBound, floor)
        return ranges.contains { $0.lowerBound <= lower && range.upperBound <= $0.upperBound }
    }

    /// The ACK frame reporting every tracked range, or `nil` before anything was received.
    public func ackFrame(delay: UInt64 = 0) -> QUICFrame? {
        guard let first = ranges.first else {
            return nil
        }
        var extra: [QUICACKRange] = []
        var previousSmallest = first.lowerBound
        for range in ranges.dropFirst() {
            // RFC 9000 §19.3.1: gaps and lengths are each encoded minus their implied minimum.
            extra.append(
                QUICACKRange(
                    gap: previousSmallest - range.upperBound - 2,
                    length: range.upperBound - range.lowerBound
                )
            )
            previousSmallest = range.lowerBound
        }
        return .ack(
            largest: first.upperBound,
            delay: delay,
            firstRange: first.upperBound - first.lowerBound,
            extraRanges: extra
        )
    }
}
