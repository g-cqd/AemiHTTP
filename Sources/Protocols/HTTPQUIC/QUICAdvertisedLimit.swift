//
//  QUICAdvertisedLimit.swift
//  HTTPQUIC
//
//  The moving limit behind every credit an endpoint grants (RFC 9000 §4.2): it trails what was
//  released by one window and is re-announced only once half a window was freed, which keeps
//  MAX_* frames rare without ever stalling a peer that keeps up.
//

/// A limit advertised to the peer that moves forward as credit is released.
struct QUICAdvertisedLimit: Sendable, Equatable {
    /// How far past the released amount the peer may go.
    let window: UInt64
    /// The largest limit the protocol can express.
    let ceiling: UInt64
    /// The limit last advertised.
    private(set) var limit: UInt64

    init(window: UInt64, ceiling: UInt64) {
        let capped = min(window, ceiling)
        self.window = capped
        self.ceiling = ceiling
        self.limit = capped
    }

    /// Moves the limit to `released + window` once that frees at least half a window.
    ///
    /// Returns the new limit to announce, or `nil` while the move would be too small to be worth it.
    mutating func release(through released: UInt64) -> UInt64? {
        let (candidate, overflow) = released.addingReportingOverflow(window)
        let next = overflow ? ceiling : min(candidate, ceiling)
        guard next > limit, next - limit >= max(1, window / 2) else {
            return nil
        }
        limit = next
        return next
    }
}
