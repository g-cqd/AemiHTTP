//
//  QUICReceiveCredit.swift
//  HTTPQUIC
//
//  RFC 9000 §4.1–§4.2 receive credit. It is re-advertised from what the application *consumed*,
//  never from what merely arrived, so a peer cannot make the endpoint buffer more than one window
//  per flow.
//

/// Receive-side credit for one flow, a stream or the whole connection (RFC 9000 §4.1, §4.2).
public struct QUICReceiveCredit: Sendable, Equatable {
    /// The largest value a QUIC variable-length integer can carry (RFC 9000 §16).
    static let varintMax: UInt64 = (1 << 62) - 1

    private var advertised: QUICAdvertisedLimit
    /// How far past the consumed offset the peer may send.
    public var window: UInt64 { advertised.window }
    /// The highest offset advertised to the peer (`MAX_DATA` or `MAX_STREAM_DATA`).
    public var limit: UInt64 { advertised.limit }
    /// The highest offset the peer has sent.
    public private(set) var highestReceived: UInt64 = 0
    /// How many bytes the application has taken.
    public private(set) var consumed: UInt64 = 0

    /// Creates credit whose first advertised limit equals `window`.
    public init(window: UInt64) {
        advertised = QUICAdvertisedLimit(window: window, ceiling: Self.varintMax)
    }

    /// Records data reaching offset `end` and returns how much that raised the highest offset.
    ///
    /// Retransmitted or reordered data below the highest offset returns `0`.
    public mutating func receive(upTo end: UInt64) throws(QUICProtocolError) -> UInt64 {
        guard end <= limit else {
            throw .transport(.flowControl, "flow-control limit exceeded")
        }
        guard end > highestReceived else {
            return 0
        }
        defer { highestReceived = end }
        return end - highestReceived
    }

    /// Records `count` bytes handed to the application.
    ///
    /// Returns the new limit to advertise once the application has freed half a window, else `nil`.
    public mutating func consume(_ count: UInt64) -> UInt64? {
        consumed = min(highestReceived, consumed.addingReportingOverflow(count).partialValue)
        return advertised.release(through: consumed)
    }
}
