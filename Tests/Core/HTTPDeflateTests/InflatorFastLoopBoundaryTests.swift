//
//  InflatorFastLoopBoundaryTests.swift
//  HTTPDeflateTests
//
//  Regression tests for the Variant-4 64-bit fast-loop boundary bugs in Inflator+Symbols:
//  - Entering the fast loop with bitCount == 64 used to wrap `word &<< 64` and decrement `inPos`.
//  - Exiting the fast loop left lookahead bits populated above `bitCount`, corrupting the next
//    `alignToByte()` + `refill()` on a subsequent sync-flush stored block (Autobahn 12.1.14/15).
//

import HTTPDeflate
import Testing

@Suite("HTTPDeflate — fast-loop bit-buffer boundary & sync-flush takeover")
struct InflatorFastLoopBoundaryTests {
    @Test("sync-flushed multi-message payloads up to 512 KiB round-trip across context takeover")
    func multiMessageSyncFlushLargePayloads() throws {
        var deflator = Deflator()
        var inflator = Inflator()
        let syncTail: [UInt8] = [0x00, 0x00, 0xFF, 0xFF]

        // Mirrors Autobahn 12.1.10–12.1.16: escalating text/structured messages with sync flush
        // and persistent context takeover across messages.
        let sizes = [1_024, 16_384, 65_536, 131_072, 262_144, 524_288]
        for (idx, size) in sizes.enumerated() {
            var payload = [UInt8](repeating: 0, count: size)
            var state: UInt64 = 0x9e37_79b9_7f4a_7c15 ^ UInt64(idx + 1)
            for i in 0 ..< size {
                // Mix compressible runs and high-entropy segments so both dynamic & stored blocks
                // and long back-references exercise the fast loop exit into sync-flush markers.
                if (i & 0xFF) < 180 {
                    payload[i] = UInt8(0x61 + ((i >> 2) % 26))
                }
                else {
                    state ^= state << 13
                    state ^= state >> 7
                    state ^= state << 17
                    payload[i] = UInt8(0x20 + (state % 95))
                }
            }

            var wire: [UInt8] = []
            let cProg = deflator.pump(payload, appendingTo: &wire, flush: .sync)
            #expect(cProg == .needsInput)
            #expect(wire.suffix(4).elementsEqual(syncTail))

            var decoded: [UInt8] = []
            let iProg = try inflator.pump(wire, appendingTo: &decoded, limit: size + 1_024)
            #expect(iProg == .needsInput)
            #expect(decoded == payload)
        }
    }
}
