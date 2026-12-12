import HTTPCore
import Testing

@Suite("BrotliCodec & RFC 9842 CompressionDictionary")
struct BrotliAndRFC9842Tests {
    @Test("BrotliCodec compresses on Darwin and returns smaller payload for repetitive HTML")
    func brotliCodec() {
        #if canImport(Compression) || canImport(CBrotli)
            #expect(BrotliCodec.isAvailable)
            let repeated = String(
                repeating: "<section class=\"hero\"><h1>Esperluette</h1></section>",
                count: 40
            )
            let sample = Array(repeated.utf8)
            let compressed = BrotliCodec.compress(sample, quality: 11)
            #expect(compressed != nil)
            if let compressed {
                #expect(compressed.count < sample.count / 3)
            }
        #endif
    }

    @Test("CompressionDictionary emits RFC 9842 Use-As-Dictionary and round-trips dcz frames")
    func rfc9842Framing() throws {
        let header = try CompressionDictionary.useAsDictionaryHeader(
            match: "/*",
            matchDest: ["document"],
            id: "site-v1"
        )
        #expect(header == "match=\"/*\", match-dest=(\"document\"), id=\"site-v1\"")

        let fakeHash = [UInt8](repeating: 0xAB, count: 32)
        let fakeZstd: [UInt8] = [0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x01]
        let framed = CompressionDictionary.frameDCZ(
            zstdPayload: fakeZstd,
            dictionarySHA256: fakeHash
        )
        #expect(framed != nil)
        if let framed {
            let parsed = CompressionDictionary.parseDCZ(framed)
            #expect(parsed != nil)
            #expect(parsed?.dictionarySHA256 == fakeHash)
            #expect(Array(parsed?.zstdPayload ?? []) == fakeZstd)
        }
    }
}
