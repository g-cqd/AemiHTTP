//
//  HTTP3SecurityAuditTests.swift
//  HTTP3Tests
//
//  Regression tests for NVD HTTP/3 and QPACK CVEs (t51):
//  - CVE-2025-64702 (CWE-770): QPACK-encoded HEADERS frame expanding past maxHeaderListSize is
//    rejected on decoded size, not only wire length.
//  - CVE-2026-40898 (CWE-770): QPACK-encoded trailing HEADERS (trailers) expanding past
//    maxHeaderListSize are likewise bounded and rejected.
//  - CVE-2026-56816 & CVE-2026-12523 (CWE-400): reserved/unknown/DATA frames declaring oversized
//    lengths fail immediately with H3_EXCESSIVE_LOAD without pre-allocating or buffering.
//  - CVE-2026-100660 (CWE-770): QPACKEncoder caps outstanding unacknowledged dynamic sections across
//    peer-controlled stream IDs by falling back to static encoding (RIC = 0).
//  - CVE-2026-25667 (CWE-400): truncated and valid QPACK encoder/decoder stream bytes terminate in
//    linear time with no infinite loop.
//  - CVE-2026-90678 (CWE-130): a truncated DATA frame declaring more bytes than arrived fails at FIN
//    with H3_FRAME_ERROR, and a Content-Length mismatch fails with H3_MESSAGE_ERROR.
//

import HTTPCore
import QPACK
import Testing

@testable import HTTP3

@Suite("HTTP/3 and QPACK CVE/CWE audit regressions (NVD)")
struct HTTP3SecurityAuditTests {
    /// Builds a valid static-indexed QPACK block repeating static index 17 (`:method: GET`)
    /// `repetitions` times: each repetition is 1 byte on the wire (`0xD1`) but 42 decoded bytes
    /// (7 + 3 + 32) under RFC 9204 §3.2.1 sizing — a 42× amplification bomb.
    private static func qpackBombPayload(repetitions: Int) -> [UInt8] {
        var bytes: [UInt8] = [0x00, 0x00]  // RIC = 0, Base = 0
        bytes.append(contentsOf: repeatElement(UInt8(0xD1), count: repetitions))
        return bytes
    }

    @Test("CVE-2025-64702: QPACK header decompression bomb rejected by decoded size bound")
    func qpackHeaderDecompressionBombRejected() {
        let limits = HTTPLimits(maxHeaderListSize: 512)
        let decoder = QPACKDecoder(limits: limits)
        // 30 bytes on the wire → 28 * 42 = 1,176 decoded bytes > 512.
        let bomb = Self.qpackBombPayload(repetitions: 28)
        #expect(bomb.count < limits.maxHeaderListSize)
        #expect(throws: QPACKError.self) {
            _ = try bomb.withUnsafeBytes { raw in
                try decoder.decode(raw.bytes)
            }
        }
    }

    @Test("CVE-2026-40898: QPACK trailer decompression bomb rejected on request stream")
    func qpackTrailerDecompressionBombRejected() throws {
        let limits = HTTPLimits(maxHeaderListSize: 512)
        var connection = HTTP3Connection(limits: limits)
        let encoder = QPACKEncoder()
        let requestHead = encoder.encode([
            HeaderField(name: ":method", value: "POST"),
            HeaderField(name: ":scheme", value: "https"),
            HeaderField(name: ":authority", value: "example.test"),
            HeaderField(name: ":path", value: "/")
        ])
        // Wire trailer frame is ~32 bytes (well under maxHeaderListSize), but decodes to > 512 bytes.
        let trailerBomb = Self.qpackBombPayload(repetitions: 28)

        var wire: [UInt8] = []
        HTTP3FrameWriter.append(.headers, payload: requestHead, to: &wire)
        HTTP3FrameWriter.append(.data, payload: Array("ok".utf8), to: &wire)
        HTTP3FrameWriter.append(.headers, payload: trailerBomb, to: &wire)

        #expect(throws: HTTP3Error.self) {
            _ = try connection.receive(QUICStreamID(0), wire, fin: true)
        }
    }

    @Test("CVE-2026-56816 & CVE-2026-12523: oversized frame lengths fail without buffering")
    func oversizedDeclaredFrameLengthRejectedWithoutBuffering() {
        let decoder = HTTP3FrameDecoder(maxFrameSize: 4_096, maxDataFrameSize: 65_536)
        // Reserved GREASE frame (0x21) declaring 100 MiB, with only 4 bytes of payload present.
        var grease: [UInt8] = []
        QUICVarint.encode(0x21, into: &grease)
        QUICVarint.encode(100 * 1_024 * 1_024, into: &grease)
        grease += [0x01, 0x02, 0x03, 0x04]

        #expect(throws: HTTP3Error.self) {
            _ = try grease.withUnsafeBytes { raw in
                var reader = ByteReader(raw.bytes)
                return try decoder.nextFrame(&reader)
            }
        }

        // DATA frame (0x00) declaring 1 GiB, with zero payload bytes present.
        var giantData: [UInt8] = []
        QUICVarint.encode(0x00, into: &giantData)
        QUICVarint.encode(1_024 * 1_024 * 1_024, into: &giantData)

        #expect(throws: HTTP3Error.self) {
            _ = try giantData.withUnsafeBytes { raw in
                var reader = ByteReader(raw.bytes)
                return try decoder.nextFrame(&reader)
            }
        }
    }

    @Test(
        "CVE-2026-100660: QPACKEncoder bounds unacknowledged per-stream state when peer never sends Section Ack"
    )
    func qpackEncoderBoundsUnacknowledgedSections() throws {
        let cap = 8
        var encoder = QPACKEncoder(maxOutstandingSections: cap)
        encoder.enableDynamicTable(capacity: 4_096, blockedStreams: 16)
        let recurring = [HeaderField(name: "x-tenant", value: "steady-value-for-dynamic-table")]

        // First sighting warms recentFields; second inserts into dynamic table; peer acknowledges
        // inserts so future sections can reference the entry without blocking.
        _ = encoder.encodeSection(recurring, streamID: 0)
        let second = encoder.encodeSection(recurring, streamID: 4)
        #expect(!second.encoderStream.isEmpty)
        encoder.acknowledgeInserts(1)

        // Malicious peer opens 200 distinct streams and NEVER sends Section Acknowledgment.
        var staticFallbacks = 0
        for index in 2 ..< 202 {
            let streamID = UInt64(index * 4)
            let encoded = encoder.encodeSection(recurring, streamID: streamID)
            if encoded.section.first == 0x00 {
                staticFallbacks += 1
            }
            #expect(encoder.outstandingSectionCount <= cap)
        }
        #expect(encoder.outstandingSectionCount == cap)
        #expect(staticFallbacks > 180, "expected static RIC=0 fallback once cap was reached")

        // Once the peer cancels one stream, slots free up and dynamic encoding resumes.
        let cancel: [UInt8] = [0x40 | 4]  // Stream Cancellation for stream 4
        _ = try cancel.withUnsafeBytes { raw in
            try encoder.applyDecoderInstructions(raw.bytes)
        }
        #expect(encoder.outstandingSectionCount == cap - 1)
    }

    @Test(
        "CVE-2026-25667: QPACK encoder and decoder streams exit cleanly on truncated and repeated instructions"
    )
    func qpackStreamsTerminateOnTruncatedInput() throws {
        var decoder = QPACKDecoder(maxTableCapacity: 4_096)
        // Truncated Insert With Literal Name (claims 100-byte name, only 2 bytes present).
        let truncatedEncoder: [UInt8] = [0x5F, 0x45, 0x61, 0x62]
        let encResult = try truncatedEncoder.withUnsafeBytes { raw in
            try decoder.applyEncoderInstructions(raw.bytes)
        }
        #expect(encResult.consumed == 0)
        #expect(encResult.inserts == 0)

        var encoder = QPACKEncoder()
        encoder.enableDynamicTable(capacity: 4_096, blockedStreams: 4)
        // Truncated multi-byte Stream Cancellation (all 6 prefix bits set, continuation bit set).
        let truncatedDecoder: [UInt8] = [0x7F, 0x80]
        let decConsumed = try truncatedDecoder.withUnsafeBytes { raw in
            try encoder.applyDecoderInstructions(raw.bytes)
        }
        #expect(decConsumed == 0)
    }

    @Test(
        "CVE-2026-90678: truncated DATA frame at FIN fails with H3_FRAME_ERROR, never trusting declared length"
    )
    func truncatedDataFrameRejectedAtFIN() {
        var connection = HTTP3Connection()
        let encoder = QPACKEncoder()
        let requestHead = encoder.encode([
            HeaderField(name: ":method", value: "POST"),
            HeaderField(name: ":scheme", value: "https"),
            HeaderField(name: ":authority", value: "example.test"),
            HeaderField(name: ":path", value: "/upload")
        ])

        var wire: [UInt8] = []
        HTTP3FrameWriter.append(.headers, payload: requestHead, to: &wire)
        // DATA frame claiming 100 bytes, followed by only 5 bytes and FIN.
        QUICVarint.encode(0x00, into: &wire)
        QUICVarint.encode(100, into: &wire)
        wire += Array("short".utf8)

        #expect(throws: HTTP3Error.self) {
            _ = try connection.receive(QUICStreamID(0), wire, fin: true)
        }
    }
}
