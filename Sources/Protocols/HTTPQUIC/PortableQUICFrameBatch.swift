//
//  PortableQUICFrameBatch.swift
//  HTTPQUIC
//
//  What the frames of one packet ask of a portable QUIC connection, gathered under its lock by
//  ``PortableQUICSendState/applyFrames(_:space:role:makeStream:)`` and acted on after the lock is
//  released: nothing here runs I/O or resumes a waiter while the lock is held.
//

/// The effects of one packet's frames, to apply outside the connection's lock.
public struct PortableQUICFrameBatch: Sendable {
    /// CRYPTO data now contiguous for TLS.
    public var cryptoData: [UInt8] = []
    /// Stream data, ends and resets to hand to readers.
    public var deliveries: [PortableQUICDelivery] = []
    /// Frames of 1-RTT packets declared lost, to send again.
    public var lostFrames: [QUICFrame] = []
    /// PATH_CHALLENGE payloads to echo in PATH_RESPONSE frames (RFC 9000 §8.2.2).
    public var pathChallenges: [[UInt8]] = []
    /// MAX_STREAMS grants from the peer, in order.
    public var streamGrants: [(bidirectional: Bool, maximum: UInt64)] = []

    /// Creates an empty batch.
    public init() {
        // Nothing gathered yet.
    }

    /// Merges `other` into this batch, coalescing contiguous non-reset stream deliveries to the
    /// same stream so bulk downloads wake the stream consumer once per socket-drain batch.
    public mutating func merge(_ other: Self) {
        if !other.cryptoData.isEmpty { cryptoData.append(contentsOf: other.cryptoData) }
        if !other.lostFrames.isEmpty { lostFrames.append(contentsOf: other.lostFrames) }
        if !other.pathChallenges.isEmpty { pathChallenges.append(contentsOf: other.pathChallenges) }
        if !other.streamGrants.isEmpty { streamGrants.append(contentsOf: other.streamGrants) }
        for delivery in other.deliveries {
            if delivery.resetCode == nil,
                let lastIndex = deliveries.indices.last,
                deliveries[lastIndex].resetCode == nil,
                deliveries[lastIndex].stream.id == delivery.stream.id
            {
                deliveries[lastIndex].coalesce(delivery)
            }
            else {
                deliveries.append(delivery)
            }
        }
    }
}
