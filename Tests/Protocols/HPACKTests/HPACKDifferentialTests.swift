//
//  HPACKDifferentialTests.swift
//  HPACKTests
//
//  Differential testing of our HPACK and RFC 7541 Appendix B Huffman codecs against
//  `golang.org/x/net/http2/hpack` (via `QUICGoPeer.differential`, t49).
//

import HPACK
import HTTPCore
import HTTPTestSupport
import Testing

@Suite("Differential — HPACK & Huffman vs golang.org/x/net/http2/hpack")
struct HPACKDifferentialTests {
    static var oracleAvailable: Bool { QUICGoPeer.executable != nil }

    @Test(
        "All 61 RFC 7541 Appendix A static table entries match golang.org/x/net/http2/hpack verbatim",
        .enabled(if: oracleAvailable, "needs Go and the quicgo interop peer")
    )
    func staticTableMatchesRFC7541() throws {
        let blocks: [[UInt8]] = (1 ... 61).map { [UInt8(0x80 | $0)] }
        let goDecoded = try QUICGoPeer.differential(
            .init(op: "hpack-decode-independent", blocks: blocks, maxSize: 4_096)
        )
        for (offset, block) in blocks.enumerated() {
            var decoder = HPACKDecoder(maxDynamicTableSize: 4_096)
            let ours =
                try block.withUnsafeBytes { raw in
                    try decoder.decode(raw.bytes)
                }
                .map { QUICGoPeer.DiffHeader(name: $0.name, value: $0.value) }
            #expect(ours == goDecoded[offset].headers, "HPACK static index \(offset + 1) diverged")
        }
    }

    @Test(
        "Huffman encoding matches golang.org/x/net/http2/hpack byte-for-byte, and decoding agrees",
        .enabled(if: oracleAvailable, "needs Go and the quicgo interop peer")
    )
    func huffmanDifferential() throws {
        var rng = SeededRNG(seed: .named("huffman.differential"))
        var inputs: [[UInt8]] = [
            [],
            Array(0 ... 255),
            Array("www.example.com".utf8),
            Array("no-cache".utf8),
            Array("custom-key=custom-value; Max-Age=3600".utf8)
        ]
        for length in [1, 2, 7, 15, 32, 64, 128, 256] {
            for _ in 0 ..< 20 {
                inputs.append((0 ..< length).map { _ in UInt8.random(in: 0 ... 255, using: &rng) })
            }
        }

        let goEncoded = try QUICGoPeer.differential(.init(op: "huffman-encode", inputs: inputs))
        var encodedBlocks: [[UInt8]] = []
        for (index, raw) in inputs.enumerated() {
            let ours = Huffman.encode(raw)
            let theirs = try #require(goEncoded[index].decodedBytes)
            #expect(ours == theirs, "Huffman encode diverged at index \(index)")
            encodedBlocks.append(ours)
        }

        let hostile: [[UInt8]] = [
            [0x00],
            [0xFF],
            [0xFF, 0xFF, 0xFF, 0xFC],
            [0xAE, 0xC3, 0x77, 0x1A, 0x4B, 0x00]
        ]
        let allDecode = encodedBlocks + hostile
        let goDecoded = try QUICGoPeer.differential(.init(op: "huffman-decode", inputs: allDecode))
        for (index, wire) in allDecode.enumerated() {
            let ours: [UInt8]? = wire.withUnsafeBytes { raw in
                try? Huffman.decode(raw.bytes)
            }
            #expect(ours == goDecoded[index].decodedBytes, "Huffman decode diverged at \(index)")
        }
    }

    @Test(
        "Stateful HPACK encode/decode agrees in both directions across 60 dynamic-table blocks",
        .enabled(if: oracleAvailable, "needs Go and the quicgo interop peer")
    )
    func statefulHPACKBothDirections() throws {
        var ourEncoder = HPACKEncoder(maxDynamicTableSize: 4_096)
        var ourDecoder = HPACKDecoder(maxDynamicTableSize: 4_096)
        try CodecDifferentialSupport.verifyBidirectional(
            lists: CodecDifferentialSupport.headerCorpus(seed: "hpack.differential.corpus"),
            encodeOp: "hpack-encode",
            decodeOp: "hpack-decode",
            maxSize: 4_096,
            ourEncode: { list in
                ourEncoder.encode(list.map { HPACKField(name: $0.name, value: $0.value) })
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
        "Mutated HPACK blocks agree on decoded headers whenever both decoders accept",
        .enabled(if: oracleAvailable, "needs Go and the quicgo interop peer")
    )
    func mutatedHPACKDifferential() throws {
        var encoder = HPACKEncoder(maxDynamicTableSize: 0)
        let seedBlock = encoder.encode([
            HPACKField(name: ":method", value: "POST"),
            HPACKField(name: ":path", value: "/submit"),
            HPACKField(name: "content-type", value: "application/json"),
            HPACKField(name: "x-custom", value: "differential-seed")
        ])
        let invalid: [[UInt8]] = [
            [0x80],
            [0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
            [0x00, 0x81, 0x00]
        ]
        let blocks = CodecDifferentialSupport.mutatedBlocks(
            seed: "hpack.differential.mutated",
            from: seedBlock,
            canonicalInvalid: invalid
        )
        try CodecDifferentialSupport.verifyMutated(
            blocks: blocks,
            canonicalInvalidCount: invalid.count,
            decodeOp: "hpack-decode-independent",
            maxSize: 4_096
        ) { block in
            var decoder = HPACKDecoder(maxDynamicTableSize: 4_096)
            return block.withUnsafeBytes { raw in
                (try? decoder.decode(raw.bytes))?
                    .map { QUICGoPeer.DiffHeader(name: $0.name, value: $0.value) }
            }
        }
    }
}
