//
//  QPACKDifferentialTests.swift
//  QPACKTests
//
//  Differential testing of our QPACK codec (RFC 9204) against `github.com/quic-go/qpack`
//  (via `QUICGoPeer.differential`, t49).
//

import HTTPCore
import HTTPTestSupport
import QPACK
import Testing

@Suite("Differential — QPACK vs github.com/quic-go/qpack")
struct QPACKDifferentialTests {
    static var oracleAvailable: Bool { QUICGoPeer.executable != nil }

    @Test(
        "All 99 RFC 9204 Appendix A static table entries match github.com/quic-go/qpack verbatim",
        .enabled(if: oracleAvailable, "needs Go and the quicgo interop peer")
    )
    func staticTableMatchesRFC9204() throws {
        let blocks: [[UInt8]] = (0 ..< 99)
            .map { index in
                index < 63
                    ? [0x00, 0x00, UInt8(0xC0 | index)] : [0x00, 0x00, 0xFF, UInt8(index - 63)]
            }
        let goDecoded = try QUICGoPeer.differential(.init(op: "qpack-decode", blocks: blocks))
        let decoder = QPACKDecoder()
        for (index, block) in blocks.enumerated() {
            let ours =
                try block.withUnsafeBytes { raw in
                    try decoder.decode(raw.bytes)
                }
                .map { QUICGoPeer.DiffHeader(name: $0.name, value: $0.value) }
            #expect(ours == goDecoded[index].headers, "QPACK static index \(index) diverged")
        }
    }

    @Test(
        "QPACK encode/decode agrees in both directions across 60 header lists",
        .enabled(if: oracleAvailable, "needs Go and the quicgo interop peer")
    )
    func qpackBothDirections() throws {
        let ourEncoder = QPACKEncoder()
        let ourDecoder = QPACKDecoder()
        try CodecDifferentialSupport.verifyBidirectional(
            lists: CodecDifferentialSupport.headerCorpus(seed: "qpack.differential.corpus"),
            encodeOp: "qpack-encode",
            decodeOp: "qpack-decode",
            ourEncode: { list in
                ourEncoder.encode(list.map { HeaderField(name: $0.name, value: $0.value) })
            },
            ourDecode: { wire in
                try wire.withUnsafeBytes { raw in
                    try ourDecoder.decode(raw.bytes)
                }
                .map { QUICGoPeer.DiffHeader(name: $0.name, value: $0.value) }
            }
        )
    }

    @Test(
        "Mutated QPACK blocks agree on decoded headers whenever both decoders accept",
        .enabled(if: oracleAvailable, "needs Go and the quicgo interop peer")
    )
    func mutatedQPACKDifferential() throws {
        let encoder = QPACKEncoder()
        let seedBlock = encoder.encode([
            HeaderField(name: ":method", value: "GET"),
            HeaderField(name: ":scheme", value: "https"),
            HeaderField(name: ":path", value: "/diff"),
            HeaderField(name: "x-qpack", value: "differential-seed")
        ])
        let invalid: [[UInt8]] = [
            [],
            [0x00],
            [0x00, 0x00, 0xFF, 0x7F]
        ]
        let blocks = CodecDifferentialSupport.mutatedBlocks(
            seed: "qpack.differential.mutated",
            from: seedBlock,
            canonicalInvalid: invalid
        )
        let decoder = QPACKDecoder()
        try CodecDifferentialSupport.verifyMutated(
            blocks: blocks,
            canonicalInvalidCount: invalid.count,
            decodeOp: "qpack-decode"
        ) { block in
            block.withUnsafeBytes { raw in
                (try? decoder.decode(raw.bytes))?
                    .map { QUICGoPeer.DiffHeader(name: $0.name, value: $0.value) }
            }
        }
    }
}
