/// Result of processing an inbound `ACK` frame in ``QUICLossRecovery``.
public struct QUICAckOutcome: Sendable {
    /// Frames from packets declared lost that must be retransmitted (CRYPTO, STREAM, RESET_STREAM, MAX_DATA, etc.).
    public let lostFrames: [QUICFrame]
    /// Number of newly acknowledged bytes removed from `bytesInFlight`.
    public let newlyAckedBytes: Int
}
