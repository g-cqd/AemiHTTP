//
//  QUICStreamSupport.swift
//  HTTPQUIC
//
//  Shared ordered byte-stream reassembly and async ``QUICStream`` channel backing both portable
//  QUIC client and server connections.
//

/// Ordered reassembly buffer for QUIC `CRYPTO` or `STREAM` frames arriving out of order.
///
/// Out-of-order data is kept as disjoint, coalesced ranges, so the gap limit counts holes, not
/// frames. A limit that would be exceeded throws: dropping data the peer saw acknowledged would
/// lose it for good (CWE-770 bounded without silent loss).
public struct QUICByteReassembler: Sendable {
    /// A buffering limit was reached; the connection must close.
    public struct LimitExceeded: Error, Sendable, Equatable {
        /// What was exceeded.
        public let reason: String
    }

    /// How far past the delivered offset a CRYPTO space may buffer (RFC 9000 §7.5: at least 4 KiB).
    public static let cryptoMaxBufferedBytes: UInt64 = 128 * 1_024
    /// How many separate holes a CRYPTO space may have.
    public static let cryptoMaxGaps = 32
    /// How many separate holes a stream may have; flow control bounds its bytes.
    public static let streamMaxGaps = 128

    private let maxBufferedBytes: UInt64
    private let maxGaps: Int
    private var nextOffset: UInt64 = 0
    /// Disjoint, non-adjacent ranges past `nextOffset`, ascending by offset.
    private var pending: [(offset: UInt64, bytes: [UInt8])] = []
    /// Final stream byte offset once a `FIN` frame has been observed.
    public private(set) var finOffset: UInt64?

    /// Creates a reassembler that holds data up to `maxBufferedBytes` past what it delivered, in at
    /// most `maxGaps` separate ranges.
    public init(maxBufferedBytes: UInt64, maxGaps: Int) {
        self.maxBufferedBytes = maxBufferedBytes
        self.maxGaps = max(1, maxGaps)
    }

    /// A reassembler for one CRYPTO packet number space.
    public static func crypto() -> Self {
        Self(maxBufferedBytes: cryptoMaxBufferedBytes, maxGaps: cryptoMaxGaps)
    }

    /// A reassembler for a stream whose flow-control window is `window`.
    public static func stream(window: UInt64) -> Self {
        Self(maxBufferedBytes: window, maxGaps: streamMaxGaps)
    }

    /// How many separate out-of-order ranges are held.
    public var gapCount: Int { pending.count }

    /// Accepts a segment; returns the bytes now contiguous from the delivered offset, and whether
    /// the end of the stream was reached.
    public mutating func accept(
        offset: UInt64,
        data: [UInt8],
        fin: Bool = false
    ) throws(LimitExceeded) -> (bytes: [UInt8], fin: Bool) {
        let (end, overflow) = offset.addingReportingOverflow(UInt64(data.count))
        guard !overflow else {
            throw LimitExceeded(reason: "segment end overflows")
        }
        if fin { finOffset = end }
        if end > nextOffset, !data.isEmpty {
            guard end - nextOffset <= maxBufferedBytes else {
                throw LimitExceeded(reason: "data too far past the delivered offset")
            }
            let start = max(offset, nextOffset)
            try store(start, Array(data[Int(start - offset)...]))
        }
        var out: [UInt8] = []
        if let first = pending.first, first.offset == nextOffset {
            out = first.bytes
            nextOffset += UInt64(out.count)
            pending.removeFirst()
        }
        let reachedFin = finOffset.map { nextOffset >= $0 } ?? false
        return (out, reachedFin)
    }

    /// Merges `bytes` at `start` into the pending ranges, coalescing overlapping and adjacent ones.
    private mutating func store(_ start: UInt64, _ bytes: [UInt8]) throws(LimitExceeded) {
        var mergedStart = start
        var merged = bytes
        var mergedEnd = start + UInt64(bytes.count)
        // Ranges that overlap or touch [start, end] fold into one.
        let first =
            pending.firstIndex { $0.offset + UInt64($0.bytes.count) >= mergedStart }
            ?? pending.count
        var last = first
        while last < pending.count, pending[last].offset <= mergedEnd {
            let range = pending[last]
            let rangeEnd = range.offset + UInt64(range.bytes.count)
            if range.offset < mergedStart {
                merged = Array(range.bytes[..<Int(mergedStart - range.offset)]) + merged
                mergedStart = range.offset
            }
            if rangeEnd > mergedEnd {
                merged += range.bytes[Int(mergedEnd - range.offset)...]
                mergedEnd = rangeEnd
            }
            last += 1
        }
        let newCount = pending.count - (last - first) + 1
        guard newCount <= maxGaps else {
            throw LimitExceeded(reason: "too many out-of-order ranges")
        }
        pending.replaceSubrange(first ..< last, with: [(mergedStart, merged)])
    }
}
