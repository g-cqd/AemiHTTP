import HTTPQUIC
import Testing

/// Reassembly limits fail loudly: data that was acknowledged must never be dropped silently, and a
/// peer must not be able to make the receiver hold more than a bounded amount (CWE-770).
@Suite("QUIC reassembly limits close the connection instead of losing acknowledged data")
struct QUICByteReassemblerLimitTests {
    @Test("Adjacent out-of-order segments coalesce, so the limit counts gaps, not frames")
    func adjacentSegmentsCoalesce() throws {
        var reassembler = QUICByteReassembler(maxBufferedBytes: 1_000, maxGaps: 2)
        for start in stride(from: 10, to: 100, by: 10) {
            let (ready, _) = try reassembler.accept(
                offset: UInt64(start),
                data: Array(repeating: UInt8(start), count: 10)
            )
            #expect(ready.isEmpty)
        }
        #expect(reassembler.gapCount == 1)
        let (ready, _) = try reassembler.accept(offset: 0, data: Array(repeating: 0, count: 10))
        #expect(ready.count == 100)
        #expect(reassembler.gapCount == 0)
    }

    @Test("Too many separate gaps is an error, not a silent drop (the class of CVE-2026-25800)")
    func tooManyGapsFails() throws {
        var reassembler = QUICByteReassembler(maxBufferedBytes: 1_000_000, maxGaps: 4)
        for index in 1 ... 4 {
            _ = try reassembler.accept(offset: UInt64(index * 2), data: [1])
        }
        #expect(throws: QUICByteReassembler.LimitExceeded.self) {
            _ = try reassembler.accept(offset: 20, data: [1])
        }
    }

    @Test("Data reaching past the buffer limit is an error, not a silent drop")
    func tooFarAheadFails() throws {
        var reassembler = QUICByteReassembler(maxBufferedBytes: 4_096, maxGaps: 8)
        _ = try reassembler.accept(offset: 4_000, data: Array(repeating: 1, count: 96))
        #expect(throws: QUICByteReassembler.LimitExceeded.self) {
            _ = try reassembler.accept(offset: 4_096, data: [1])
        }
    }

    @Test("Retransmitted and overlapping data is merged without double counting")
    func overlapsMerge() throws {
        var reassembler = QUICByteReassembler(maxBufferedBytes: 100, maxGaps: 2)
        _ = try reassembler.accept(offset: 10, data: Array(0 ..< 20))
        _ = try reassembler.accept(offset: 15, data: Array(5 ..< 40))
        _ = try reassembler.accept(offset: 10, data: Array(0 ..< 20))
        #expect(reassembler.gapCount == 1)
        let (ready, _) = try reassembler.accept(offset: 0, data: Array(repeating: 9, count: 10))
        #expect(ready == Array(repeating: 9, count: 10) + Array(0 ..< 40))
    }

    @Test("FIN is reported once all data up to the final size arrived")
    func finAfterGapFills() throws {
        var reassembler = QUICByteReassembler(maxBufferedBytes: 100, maxGaps: 2)
        let first = try reassembler.accept(offset: 5, data: [5, 6], fin: true)
        #expect(!first.fin)
        let second = try reassembler.accept(offset: 0, data: [0, 1, 2, 3, 4])
        #expect(second.fin)
        #expect(second.bytes == [0, 1, 2, 3, 4, 5, 6])
    }

    @Test("A CRYPTO space buffers at least the 4,096 bytes RFC 9000 §7.5 requires")
    func cryptoLimitHonoursTheMinimum() throws {
        var reassembler = QUICByteReassembler.crypto()
        _ = try reassembler.accept(offset: 1, data: Array(repeating: 1, count: 4_095))
        #expect(QUICByteReassembler.cryptoMaxBufferedBytes >= 4_096)
    }
}
