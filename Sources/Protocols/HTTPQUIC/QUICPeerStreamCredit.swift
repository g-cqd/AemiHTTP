//
//  QUICPeerStreamCredit.swift
//  HTTPQUIC
//
//  RFC 9000 §4.6: how many streams of one type the peer may open, re-granted as streams finish.
//

/// Credit for the streams of one type that the peer may open (RFC 9000 §4.6).
public struct QUICPeerStreamCredit: Sendable, Equatable {
    /// What happened to a stream index the peer used.
    public enum Opening: Sendable, Equatable {
        /// The index (and any lower, implicitly) is newly open.
        case opened
        /// The index was opened before; it may since have closed.
        case alreadyOpen
    }

    /// The largest stream count RFC 9000 §4.6 allows.
    public static let maximumCount: UInt64 = 1 << 60

    /// How many stream indices the peer has opened, implicitly included (§3.2).
    public private(set) var openCount: UInt64 = 0
    /// How many of those have finished and released their credit.
    public private(set) var closedCount: UInt64 = 0
    private var advertised: QUICAdvertisedLimit

    /// The stream count advertised to the peer (`initial_max_streams_*` or `MAX_STREAMS`).
    public var limit: UInt64 { advertised.limit }

    /// Creates credit for `window` concurrent streams, the first advertised count.
    public init(window: UInt64) {
        advertised = QUICAdvertisedLimit(window: window, ceiling: Self.maximumCount)
    }

    /// Records the peer using stream `index` (the stream ID shifted right by two).
    public mutating func open(index: UInt64) throws(QUICProtocolError) -> Opening {
        guard index < limit else {
            throw .transport(.streamLimit, "stream limit exceeded")
        }
        guard index >= openCount else {
            return .alreadyOpen
        }
        openCount = index + 1
        return .opened
    }

    /// Records one stream finishing.
    ///
    /// Returns the new count to advertise once half a window was released, else `nil`.
    public mutating func close() -> UInt64? {
        guard closedCount < openCount else {
            return nil
        }
        closedCount += 1
        return advertised.release(through: closedCount)
    }
}
