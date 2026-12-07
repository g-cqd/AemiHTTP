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
}
