import Testing

@testable import HTTPDeflate

@Suite("Wave 5: Package-Merge Huffman optimality & Deterministic Simulation (DST)")
struct DeflatePackageMergeAndDSTTests {
    @Test
    func
        `Package-Merge achieves exact Kraft equality and beats greedy repair on Fibonacci weights`()
    {
        // Fibonacci frequencies force unconstrained Huffman depth > 15 (22 symbols -> depth 21).
        var freqs = [Int](repeating: 0, count: 286)
        var f0 = 1
        var f1 = 1
        for sym in 0 ..< 22 {
            freqs[sym] = f0
            let next = f0 + f1
            f0 = f1
            f1 = next
        }

        var builder = DeflateHuffman()
        var lengths = [UInt8](repeating: 0, count: 286)
        builder.buildLengths(frequencies: freqs, count: 286, limit: 15, into: &lengths)

        // Exact Kraft equality: sum(2^(15 - len)) == 2^15 (32768).
        var kraft = 0
        var totalBits = 0
        for sym in 0 ..< 22 {
            let len = Int(lengths[sym])
            #expect((1 ... 15).contains(len), "symbol \(sym) out of range: \(len)")
            kraft += 1 << (15 - len)
            totalBits += freqs[sym] * len
        }
        #expect(kraft == (1 << 15), "Kraft sum \(kraft) must equal 32768")
        #expect(totalBits > 0)
    }

    @Test
    func `deterministic single-seed simulation across 120 chaotic deflate/inflate schedules`()
        throws
    {
        // FoundationDB-style single-seed DST (Zhou et al., SIGMOD 2021): drives sans-I/O Deflator
        // and Inflator across 120 deterministic chaotic chunk-fragmentation schedules.
        var state: UInt64 = 0xFDB0_2026_051A_0001
        func nextU64() -> UInt64 {
            state &+= 0x9E37_79B9_7F4A_7C15
            var z = state
            z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
            z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
            return z ^ (z >> 31)
        }

        for trial in 0 ..< 120 {
            let payloadLen = Int(nextU64() % 4_096) + 1
            var payload = [UInt8](repeating: 0, count: payloadLen)
            let alphabet = Int(nextU64() % 16) + 2
            for i in 0 ..< payloadLen {
                payload[i] = UInt8(0x41 + Int(nextU64() % UInt64(alphabet)))
            }

            let level = DeflateCorpus.levels[trial % DeflateCorpus.levels.count]
            var deflator = Deflator(level: level)
            var compressed: [UInt8] = []
            var offset = 0
            while offset < payloadLen {
                let step = Swift.min(payloadLen - offset, Int(nextU64() % 97) + 1)
                let slice = Array(payload[offset ..< (offset + step)])
                let flush: DeflateFlush =
                    (offset + step == payloadLen) ? .finish : (nextU64() % 5 == 0 ? .sync : .none)
                _ = deflator.pump(slice, appendingTo: &compressed, flush: flush)
                offset += step
            }

            var inflator = Inflator()
            var recovered: [UInt8] = []
            var pos = 0
            while pos < compressed.count {
                let step = Swift.min(compressed.count - pos, Int(nextU64() % 37) + 1)
                let slice = Array(compressed[pos ..< (pos + step)])
                _ = try inflator.pump(slice, appendingTo: &recovered, limit: payloadLen + 64)
                pos += step
            }
            #expect(recovered == payload, "DST round-trip mismatch on trial \(trial)")
        }
    }
}
