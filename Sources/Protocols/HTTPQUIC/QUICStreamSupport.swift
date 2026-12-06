//
//  QUICStreamSupport.swift
//  HTTPQUIC
//
//  Shared ordered byte-stream reassembly and async ``QUICStream`` channel backing both portable
//  QUIC client and server connections.
//

/// Ordered reassembly buffer for QUIC `CRYPTO` or `STREAM` frames arriving out of order.
public struct QUICByteReassembler: Sendable {
    /// Maximum number of distinct out-of-order segments retained at once.
    public static let maxBufferedSegments = 256
    /// Maximum total buffered out-of-order payload bytes retained at once.
    public static let maxBufferedBytes = 2 * 1_024 * 1_024

    private var nextOffset: UInt64 = 0
    private var segments: [UInt64: [UInt8]] = [:]
    private var bufferedBytes = 0
    /// Final stream byte offset once a `FIN` frame has been observed.
    public private(set) var finOffset: UInt64?

    /// Creates an empty reassembler starting at offset `0`.
    public init() {
        // Starts empty at offset 0.
    }

    /// Inserts an out-of-order segment safely (overflow-checked, bounded against CWE-400 memory exhaustion).
    public mutating func insert(
        offset: UInt64,
        data: [UInt8],
        fin: Bool = false
    ) -> (bytes: [UInt8], fin: Bool) {
        let (end, overflow) = offset.addingReportingOverflow(UInt64(data.count))
        guard !overflow else {
            return ([], false)
        }
        if fin { finOffset = end }
        if !data.isEmpty, end > nextOffset {
            let storeOffset: UInt64
            let storeData: [UInt8]
            if offset < nextOffset {
                let trim = Int(nextOffset - offset)
                storeOffset = nextOffset
                storeData = Array(data.dropFirst(trim))
            }
            else {
                storeOffset = offset
                storeData = data
            }
            let existingCount = segments[storeOffset]?.count ?? 0
            if storeData.count > existingCount {
                let delta = storeData.count - existingCount
                let isNewKey = existingCount == 0
                if !isNewKey || segments.count < Self.maxBufferedSegments,
                    bufferedBytes + delta <= Self.maxBufferedBytes
                {
                    segments[storeOffset] = storeData
                    bufferedBytes += delta
                }
            }
        }
        var out: [UInt8] = []
        while let seg = segments.removeValue(forKey: nextOffset) {
            bufferedBytes = max(0, bufferedBytes - seg.count)
            out.append(contentsOf: seg)
            nextOffset &+= UInt64(seg.count)
            let stale = segments.keys.filter { $0 < nextOffset }
            for k in stale {
                if let s = segments.removeValue(forKey: k) {
                    bufferedBytes = max(0, bufferedBytes - s.count)
                    let (segEnd, segOverflow) = k.addingReportingOverflow(UInt64(s.count))
                    if !segOverflow, segEnd > nextOffset {
                        let trim = Int(nextOffset - k)
                        let tail = Array(s.dropFirst(trim))
                        let prev = segments[nextOffset]?.count ?? 0
                        if tail.count > prev {
                            segments[nextOffset] = tail
                            bufferedBytes += tail.count - prev
                        }
                    }
                }
            }
        }
        let reachedFin = finOffset.map { nextOffset >= $0 } ?? false
        return (out, reachedFin)
    }
}
