import HTTPDeflate
import Testing

@Suite("Offline DeflateLevel.best")
struct DeflateBestTests {
    @Test("DeflateLevel.best round-trips and compresses at least as tightly as balanced")
    func deflateBestCompressesTightly() {
        var input: [UInt8] = []
        for i in 0 ..< 200 {
            let chunk =
                "<article class=\"card\"><h2>Heading \(i % 10)</h2>"
                + "<p>Repeated prose block for LZ77 matching.</p></article>\n"
            input.append(contentsOf: chunk.utf8)
        }
        let balanced = DeflateCodec.gzip(input, level: .balanced)
        let best = DeflateCodec.gzip(input, level: .best)
        #expect(best.count <= balanced.count)
        let decoded = DeflateCodec.decompress(best, format: .gzip, capacity: input.count + 64)
        #expect(decoded == input)
    }
}
