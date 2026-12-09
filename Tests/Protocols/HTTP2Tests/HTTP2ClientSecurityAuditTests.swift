//
//  HTTP2ClientSecurityAuditTests.swift
//  HTTP2Tests
//
//  Client-side HTTP/2 security regressions (t51):
//  - RFC 9113 §8.1: trailing HEADERS without END_STREAM is rejected with PROTOCOL_ERROR.
//  - CVE-2019-9512 (PING flood), CVE-2019-9515 (SETTINGS flood), CVE-2019-9518 (empty DATA flood),
//    and CVE-2024-27316 (CONTINUATION flood) from a malicious server fail with ENHANCE_YOUR_CALM.
//

import HPACK
import HTTPCore
import Testing

@testable import HTTP2

@Suite("HTTP/2 client CVE/CWE audit regressions")
struct HTTP2ClientSecurityAuditTests {
    /// Builds a raw HTTP/2 frame (9-octet header + payload).
    private static func frame(
        type: HTTP2FrameType,
        flags: HTTP2FrameFlags = [],
        streamID: HTTP2StreamID = .connection,
        payload: [UInt8] = []
    ) -> [UInt8] {
        var writer = HTTP2FrameWriter()
        writer.writeFrame(type, flags: flags, streamID: streamID, payload: payload)
        return writer.drain()
    }

    /// Creates a client connection with one open GET stream and initial server SETTINGS applied.
    private static func readyClient(
        maxControlFrames: Int = 10
    ) throws -> (
        connection: HTTP2ClientConnection, streamID: HTTP2StreamID
    ) {
        let limits = HTTPLimits(maxControlFramesPerInterval: maxControlFrames)
        var client = HTTP2ClientConnection(limits: limits)
        let streamID = try client.sendRequest(HTTPRequest(method: .get, path: "/"), endStream: true)
        _ = client.outboundBytes()
        _ = try client.receive(Self.frame(type: .settings))
        _ = client.outboundBytes()
        return (client, streamID)
    }

    /// Feeds `bytes` to `client` and asserts it fails with a connection-level `ENHANCE_YOUR_CALM`.
    private static func expectEnhanceYourCalm(
        _ client: inout HTTP2ClientConnection,
        receiving bytes: [UInt8],
        sourceLocation: SourceLocation = #_sourceLocation
    ) {
        do {
            _ = try client.receive(bytes)
            Issue.record("expected ENHANCE_YOUR_CALM", sourceLocation: sourceLocation)
        }
        catch {
            #expect(error.isConnectionError, sourceLocation: sourceLocation)
            #expect(error.code == .enhanceYourCalm, sourceLocation: sourceLocation)
        }
    }

    @Test("RFC 9113 §8.1: trailing HEADERS without END_STREAM fails with PROTOCOL_ERROR")
    func trailersWithoutEndStreamRejected() throws {
        var (client, streamID) = try Self.readyClient()
        var hpack = HPACKEncoder(maxDynamicTableSize: 0)
        let responseHeaders = hpack.encode([HPACKField(name: ":status", value: "200")])
        let trailers = hpack.encode([HPACKField(name: "x-trailer", value: "1")])

        _ = try client.receive(
            Self.frame(
                type: .headers,
                flags: [.endHeaders],
                streamID: streamID,
                payload: responseHeaders
            )
        )
        do {
            _ = try client.receive(
                Self.frame(
                    type: .headers,
                    flags: [.endHeaders],
                    streamID: streamID,
                    payload: trailers
                )
            )
            Issue.record("expected PROTOCOL_ERROR for trailers without END_STREAM")
        }
        catch {
            #expect(error.code == .protocolError)
        }
    }

    @Test(
        "CVE-2019-9512 / 9515 / 9518: server PING, SETTINGS, and empty DATA floods trip ENHANCE_YOUR_CALM"
    )
    func controlFrameFloodsRejected() throws {
        let ping = Self.frame(type: .ping, payload: [UInt8](repeating: 0x01, count: 8))
        let settings = Self.frame(type: .settings)

        for repeated in [ping, settings] {
            var (client, _) = try Self.readyClient(maxControlFrames: 6)
            var burst: [UInt8] = []
            for _ in 0 ..< 8 { burst += repeated }
            Self.expectEnhanceYourCalm(&client, receiving: burst)
        }

        // Empty non-END_STREAM DATA flood (CVE-2019-9518).
        var (client, streamID) = try Self.readyClient(maxControlFrames: 6)
        var hpack = HPACKEncoder(maxDynamicTableSize: 0)
        let head = hpack.encode([HPACKField(name: ":status", value: "200")])
        _ = try client.receive(
            Self.frame(type: .headers, flags: [.endHeaders], streamID: streamID, payload: head)
        )
        let emptyData = Self.frame(type: .data, streamID: streamID)
        var burst: [UInt8] = []
        for _ in 0 ..< 8 { burst += emptyData }
        Self.expectEnhanceYourCalm(&client, receiving: burst)
    }

    @Test("CVE-2024-27316: server CONTINUATION flood trips ENHANCE_YOUR_CALM")
    func continuationFloodRejected() throws {
        var (client, streamID) = try Self.readyClient(maxControlFrames: 20)
        var burst = Self.frame(type: .headers, streamID: streamID, payload: [0x88])
        for _ in 0 ..< 12 {
            burst += Self.frame(type: .continuation, streamID: streamID, payload: [])
        }
        Self.expectEnhanceYourCalm(&client, receiving: burst)
    }
}
