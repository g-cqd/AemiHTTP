//
//  QUICVarintDifferentialTests.swift
//  HTTPQUICTests
//
//  Differential testing of our RFC 9000 §16 variable-length integer codec (`QUICVarint`) against
//  `github.com/quic-go/quic-go/quicvarint` (via `QUICGoPeer.differential`, t49):
//  - Byte-for-byte encoding parity across all 1/2/4/8-byte boundaries and 500 random 62-bit values.
//  - Decode parity (value + consumed byte count + truncation errors) across encoded values,
//    non-minimal encodings, and 200 arbitrary/truncated byte sequences.
//

import HTTPCore
import HTTPTestSupport
import Testing

@testable import HTTPQUIC

@Suite("Differential — QUICVarint vs github.com/quic-go/quic-go/quicvarint")
struct QUICVarintDifferentialTests {
    static var oracleAvailable: Bool { QUICGoPeer.executable != nil }

    @Test(
        "QUICVarint encoding matches quic-go byte-for-byte across boundaries and 500 random values",
        .enabled(if: oracleAvailable, "needs Go and the quicgo interop peer")
    )
    func encodeDifferential() throws {
        var rng = SeededRNG(seed: .named("quicvarint.differential.encode"))
        var values: [UInt64] = [
            0, 1, 62, 63, 64, 65,
            16_382, 16_383, 16_384, 16_385,
            1_073_741_822, 1_073_741_823, 1_073_741_824, 1_073_741_825,
            (UInt64(1) << 62) - 2, (UInt64(1) << 62) - 1
        ]
        for _ in 0 ..< 500 {
            let bits = Int.random(in: 1 ... 62, using: &rng)
            let mask = (UInt64(1) << bits) - 1
            values.append(UInt64.random(in: 0 ... mask, using: &rng))
        }

        let goEncoded = try QUICGoPeer.differential(.init(op: "quicvarint-encode", values: values))
        #expect(goEncoded.count == values.count)
        for (index, value) in values.enumerated() {
            var ours: [UInt8] = []
            QUICVarint.encode(value, into: &ours)
            let theirs = try #require(goEncoded[index].decodedBytes)
            #expect(ours == theirs, "varint encode diverged for \(value)")
        }
    }

    @Test(
        "QUICVarint decoding agrees with quic-go on non-minimal, valid, and truncated inputs",
        .enabled(if: oracleAvailable, "needs Go and the quicgo interop peer")
    )
    func decodeDifferential() throws {
        var rng = SeededRNG(seed: .named("quicvarint.differential.decode"))
        var inputs: [[UInt8]] = [
            [],
            [0x00],
            [0x40],  // truncated 2-byte varint
            [0x40, 0x25],  // non-minimal encoding of 37 (RFC 9000 §16 example)
            [0x80, 0x00, 0x00],  // truncated 4-byte varint
            [0x80, 0x00, 0x00, 0x25],  // non-minimal 4-byte encoding of 37
            [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],  // truncated 8-byte varint
            [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]  // max 62-bit value
        ]
        for _ in 0 ..< 200 {
            let len = Int.random(in: 0 ... 10, using: &rng)
            inputs.append((0 ..< len).map { _ in UInt8.random(in: 0 ... 255, using: &rng) })
        }

        let goDecoded = try QUICGoPeer.differential(.init(op: "quicvarint-decode", inputs: inputs))
        #expect(goDecoded.count == inputs.count)
        for (index, rawBytes) in inputs.enumerated() {
            let ours: (value: UInt64, consumed: Int)? = rawBytes.withUnsafeBytes { raw in
                var reader = ByteReader(raw.bytes)
                guard let value = QUICVarint.decode(&reader) else {
                    return nil
                }
                return (value, rawBytes.count - reader.remaining)
            }
            if let value = goDecoded[index].value, let consumed = goDecoded[index].consumed {
                let decoded = try #require(ours, "our decoder rejected valid input \(rawBytes)")
                #expect(decoded.value == value, "value mismatch for \(rawBytes)")
                #expect(decoded.consumed == consumed, "consumed mismatch for \(rawBytes)")
            }
            else {
                #expect(ours == nil, "our decoder accepted truncated input \(rawBytes)")
            }
        }
    }
}
