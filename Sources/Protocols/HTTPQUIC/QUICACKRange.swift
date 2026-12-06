/// One additional gap/range entry in a QUIC ACK frame (RFC 9000 §19.3.1).
public struct QUICACKRange: Sendable, Equatable {
    /// Gap below the previous acknowledged range (minus 2).
    public let gap: UInt64
    /// Additional contiguous packets in this acknowledged range (minus 1).
    public let length: UInt64

    /// Creates an ACK range entry with `gap` and `length`.
    public init(gap: UInt64, length: UInt64) {
        self.gap = gap
        self.length = length
    }
}
