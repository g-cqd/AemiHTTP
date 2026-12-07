//
//  HTTP3ClientDataStreamingTests.swift
//  HTTP3Tests
//
//  A response's DATA reaches the client as it arrives, not when its frame is complete (found
//  2026-12-07 profiling a download): the client buffered a DATA frame whole before surfacing a byte,
//  appending each QUIC chunk to a growing array, so a server that sends a body as one frame (Go's
//  quic-go does) cost a copy of everything received so far per chunk — 7 MiB/s and 136 ms of CPU per
//  MiB on a 256 MiB body — and the body was held twice in memory.
//

import HTTP3
import HTTPCore
import Testing

@Suite("HTTP/3 client — DATA payload streams as it arrives")
struct HTTP3ClientDataStreamingTests {
    /// A client with request stream 0 open, and the bytes of a response HEADERS frame for it.
    private static func clientWithOpenRequest() throws -> (HTTP3ClientConnection, [UInt8]) {
        var client = HTTP3ClientConnection()
        let request = HTTPRequest(
            method: .get,
            scheme: "https",
            authority: "example.test",
            path: "/"
        )
        try client.sendRequest(
            streamID: QUICStreamID(0),
            request: request,
            body: [],
            endStream: true
        )
        // HEADERS: QPACK prefix (Required Insert Count 0, Delta Base 0), then `:status 200` from the
        // static table (index 25, indexed field line 0b11 prefix: 0xC0 | 25).
        let headers: [UInt8] = [0x01, 0x03, 0x00, 0x00, 0xC0 | 25]
        return (client, headers)
    }

    private static func data(_ events: [HTTP3ClientConnection.Event]) -> [UInt8] {
        events.flatMap { event -> [UInt8] in
            if case .responseData(_, let bytes) = event {
                return bytes
            }
            return []
        }
    }

    @Test("bytes of a DATA frame are delivered before the frame is complete")
    func partialFrameIsDelivered() throws {
        var (client, headers) = try Self.clientWithOpenRequest()
        _ = try client.receive(streamID: QUICStreamID(0), bytes: headers, fin: false)
        // DATA frame header announcing 1 000 bytes (type 0x00, length varint 0x43E8), then 300 of them.
        let first = [UInt8](repeating: 0x61, count: 300)
        let events = try client.receive(
            streamID: QUICStreamID(0),
            bytes: [0x00, 0x43, 0xE8] + first,
            fin: false
        )
        #expect(Self.data(events) == first, "the first 300 bytes arrive with their chunk")

        let rest = [UInt8](repeating: 0x62, count: 700)
        let tail = try client.receive(streamID: QUICStreamID(0), bytes: rest, fin: true)
        #expect(Self.data(tail) == rest)
        #expect(
            tail.contains {
                if case .responseEnd = $0 {
                    true
                }
                else {
                    false
                }
            })
    }

    @Test("a body sent as one large frame in many chunks is delivered whole and in order")
    func largeFrameInChunks() throws {
        var (client, headers) = try Self.clientWithOpenRequest()
        _ = try client.receive(streamID: QUICStreamID(0), bytes: headers, fin: false)
        let size = 4 << 20
        let body = (0 ..< size).map { UInt8(truncatingIfNeeded: $0 &* 31) }
        // DATA frame header: type 0x00, length as an 8-byte varint (0b11 prefix).
        var frame: [UInt8] = [0x00, 0xC0, 0, 0, 0]
        frame += [
            UInt8(size >> 24 & 0xFF), UInt8(size >> 16 & 0xFF), UInt8(size >> 8 & 0xFF),
            UInt8(size & 0xFF)
        ]
        frame += body
        var received: [UInt8] = []
        var offset = 0
        while offset < frame.count {
            let end = min(frame.count, offset + 1_350)  // a QUIC packet's worth
            let events = try client.receive(
                streamID: QUICStreamID(0),
                bytes: frame[offset ..< end],
                fin: end == frame.count
            )
            received += Self.data(events)
            offset = end
        }
        #expect(received == body)
    }

    @Test("a DATA frame truncated by FIN is still a frame error")
    func truncatedFrameAtFinIsAnError() throws {
        var (client, headers) = try Self.clientWithOpenRequest()
        _ = try client.receive(streamID: QUICStreamID(0), bytes: headers, fin: false)
        #expect(throws: HTTP3Error.self) {
            _ = try client.receive(
                streamID: QUICStreamID(0),
                bytes: [0x00, 0x43, 0xE8] + [UInt8](repeating: 0x61, count: 10),
                fin: true
            )
        }
    }
}
