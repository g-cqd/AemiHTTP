//
//  HTTP2FrameDifferentialTests.swift
//  HTTP2Tests
//
//  Differential testing of our RFC 9113 HTTP/2 frame serializer & decoder against
//  `golang.org/x/net/http2.Framer` (via `QUICGoPeer.differential`, t49):
//  - Every standard RFC 9113 frame type written by `HTTP2FrameWriter` is parsed identically by
//    Go's `http2.Framer` and our `HTTP2FrameDecoder`.
//  - 200 mutated wire frames are fed to both decoders: neither traps, and whenever both decode
//    the sequence cleanly their frame types, flags, stream IDs, and lengths match.
//

import HTTPCore
import HTTPTestSupport
import Testing

@testable import HTTP2

@Suite("Differential — HTTP/2 framing vs golang.org/x/net/http2.Framer")
struct HTTP2FrameDifferentialTests {
    static var oracleAvailable: Bool { QUICGoPeer.executable != nil }

    /// Decodes every complete frame header from `wire` using our `HTTP2FrameDecoder`, returning
    /// `nil` if decoding throws or trailing truncated bytes remain.
    private static func decodeAll(_ wire: [UInt8]) -> [QUICGoPeer.DiffH2Frame]? {
        let decoder = HTTP2FrameDecoder(maxFrameSize: 16_384)
        return wire.withUnsafeBytes { raw in
            var reader = ByteReader(raw.bytes)
            var out: [QUICGoPeer.DiffH2Frame] = []
            while reader.remaining > 0 {
                guard let frame = try? decoder.nextFrame(&reader) else {
                    return nil
                }
                out.append(
                    QUICGoPeer.DiffH2Frame(
                        type: frame.header.type.rawValue,
                        flags: frame.header.flags.rawValue,
                        streamID: frame.header.streamID.rawValue,
                        length: UInt32(frame.header.payloadLength)
                    )
                )
            }
            return out
        }
    }

    @Test(
        "All RFC 9113 frame types written by HTTP2FrameWriter parse identically in Go's http2.Framer",
        .enabled(if: oracleAvailable, "needs Go and the quicgo interop peer")
    )
    func writerMatchesGoFramer() throws {
        let stream1 = HTTP2StreamID(1)
        let stream3 = HTTP2StreamID(3)
        let settingsPayload: [UInt8] = [0x00, 0x03, 0x00, 0x00, 0x00, 0x64]
        let windowPayload: [UInt8] = [0x00, 0x01, 0x00, 0x00]
        let pingPayload = [UInt8](repeating: 0x5A, count: 8)
        let headerPayload: [UInt8] = [0x82, 0x86, 0x84]
        let dataPayload = Array("hello-h2".utf8)
        let rstPayload: [UInt8] = [0x00, 0x00, 0x00, 0x08]
        let goAwayPayload: [UInt8] = [0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00]

        var writer = HTTP2FrameWriter()
        writer.writeFrame(.settings, flags: [], streamID: .connection, payload: settingsPayload)
        writer.writeFrame(.settings, flags: [.ack], streamID: .connection, payload: [])
        writer.writeFrame(.windowUpdate, flags: [], streamID: .connection, payload: windowPayload)
        writer.writeFrame(.ping, flags: [], streamID: .connection, payload: pingPayload)
        writer.writeFrame(.headers, flags: [.endHeaders], streamID: stream1, payload: headerPayload)
        writer.writeFrame(.data, flags: [.endStream], streamID: stream1, payload: dataPayload)
        writer.writeFrame(.rstStream, flags: [], streamID: stream3, payload: rstPayload)
        writer.writeFrame(.goAway, flags: [], streamID: .connection, payload: goAwayPayload)
        let wire = writer.drain()

        let ours = try #require(Self.decodeAll(wire))
        let goResults = try QUICGoPeer.differential(.init(op: "h2-frame-decode", inputs: [wire]))
        #expect(goResults.count == 1)
        #expect(goResults[0].error == nil, "Go Framer rejected frames: \(goResults[0].error ?? "")")
        #expect(goResults[0].frames == ours)
    }

    @Test(
        "Mutated HTTP/2 wire frames agree with Go's http2.Framer whenever both decode cleanly",
        .enabled(if: oracleAvailable, "needs Go and the quicgo interop peer")
    )
    func mutatedFramesDifferential() throws {
        let dataPayload = Array("differential".utf8)
        let pingPayload: [UInt8] = [1, 2, 3, 4, 5, 6, 7, 8]
        var writer = HTTP2FrameWriter()
        writer.writeFrame(.data, flags: [], streamID: HTTP2StreamID(1), payload: dataPayload)
        writer.writeFrame(.ping, flags: [], streamID: .connection, payload: pingPayload)
        let seed = writer.drain()

        let blocks = CodecDifferentialSupport.mutatedBlocks(
            seed: "h2.frame.differential.mutated",
            from: seed,
            canonicalInvalid: [
                [0x00, 0x00, 0x05],  // truncated 9-byte header
                [0x00, 0x40, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01]  // > 16,384 payload length
            ]
        )

        let goResults = try QUICGoPeer.differential(.init(op: "h2-frame-decode", inputs: blocks))
        #expect(goResults.count == blocks.count)
        for (index, block) in blocks.enumerated() {
            let ours = Self.decodeAll(block)
            let theirs = goResults[index].frames
            if index < 2 {
                #expect(ours == nil, "our decoder accepted invalid frame case \(index)")
                #expect(theirs == nil, "Go Framer accepted invalid frame case \(index)")
            }
            else if let ours, let theirs {
                #expect(ours == theirs, "frame header mismatch at mutated block \(index)")
            }
        }
    }
}
