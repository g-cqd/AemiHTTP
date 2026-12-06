/// A tracked in-flight packet stored until acknowledged or declared lost (RFC 9002 §A.1).
public struct QUICSentPacket: Sendable {
    /// Monotonic packet number within its encryption space.
    public let packetNumber: UInt64
    /// Monotonic timestamp when the packet was sent.
    public let timeSent: ContinuousClock.Instant
    /// Wire size of the packet in bytes.
    public let sentBytes: Int
    /// Whether this packet counts as ack-eliciting (RFC 9002 §2).
    public let ackEliciting: Bool
    /// Retransmittable frames carried in this packet.
    public let frames: [QUICFrame]

    /// Creates a tracked sent-packet record.
    public init(
        packetNumber: UInt64,
        timeSent: ContinuousClock.Instant,
        sentBytes: Int,
        ackEliciting: Bool,
        frames: [QUICFrame]
    ) {
        self.packetNumber = packetNumber
        self.timeSent = timeSent
        self.sentBytes = sentBytes
        self.ackEliciting = ackEliciting
        self.frames = frames
    }
}
