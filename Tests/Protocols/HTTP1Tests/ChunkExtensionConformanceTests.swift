//
//  ChunkExtensionConformanceTests.swift
//  HTTP1Tests
//
//  Regressions for RFC 9112 §7.1.1 chunk-extension handling found by differential testing against al std/http:
//  control octets and an empty name were accepted, and legal BWS around ";" and "=" was refused.
//

import HTTPCore
import Testing

@testable import HTTP1

@Suite("RFC 9112 §7.1.1 — chunk-ext grammar (differential with al std/http)")
struct ChunkExtensionConformanceTests {
    private func decode(_ bytes: [UInt8]) -> Result<[UInt8], HTTP1ParseError> {
        var outcome: Result<[UInt8], HTTP1ParseError> = .failure(.incompleteBody)
        bytes.withUnsafeBytes { raw in
            var reader = ByteReader(raw)
            do {
                outcome = .success(try ChunkedDecoder.decode(&reader, limits: .default))
            }
            catch let error as HTTP1ParseError {
                outcome = .failure(error)
            }
            catch {
                Issue.record("unexpected error \(error)")
            }
        }
        return outcome
    }

    private func body(withExtension ext: String) -> [UInt8] {
        Array("1\(ext)\r\nx\r\n0\r\n\r\n".utf8)
    }

    @Test(
        "well-formed extensions are accepted",
        arguments: [
            ";a", ";a=b", " ; a = b", "\t;\ta\t=\t\"q;\\\"x\"", ";a=b;c=d", ";a;b", ";a=\"\"",
            ";a=\"\u{e9}\""
        ]
    )
    func acceptsWellFormed(_ ext: String) throws {
        #expect(try decode(body(withExtension: ext)).get() == [0x78], "\(ext)")
    }

    @Test(
        "control octets, empty names, bad quoting and dangling whitespace are refused",
        arguments: [
            ";", ";=b", ";a=", ";a=\"b", ";a=b\u{1}", ";a=\u{0}", ";a=b c", " ", ";a ",
            ";a=\"\u{1}\"", ";a=\"\\", ";a=b;;c", "a"
        ]
    )
    func refusesMalformed(_ ext: String) {
        if case .success = decode(body(withExtension: ext)) {
            Issue.record("accepted chunk-ext \(ext.debugDescription)")
        }
    }
}
