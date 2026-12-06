import HTTPCore
import Testing

@testable import HTTP2

@Suite("RFC 9218 — HTTP/2 PRIORITY_UPDATE Frames")
struct PriorityUpdateRFC9218Tests {
    @Test("HTTP/2 SETTINGS_NO_RFC7540_PRIORITIES (0x09) round-trips and rejects invalid values")
    func settingsNoRFC7540Priorities() throws {
        var settings = HTTP2Settings()
        settings.noRFC7540Priorities = true
        let encoded = settings.encodePayload()
        var decoded = HTTP2Settings()
        try encoded.withUnsafeBytes { raw in
            try decoded.apply(raw.bytes)
        }
        #expect(decoded.noRFC7540Priorities == true)

        let invalid: [UInt8] = [0x00, 0x09, 0x00, 0x00, 0x00, 0x02]
        #expect(throws: HTTP2Error.self) {
            var bad = HTTP2Settings()
            try invalid.withUnsafeBytes { raw in
                try bad.apply(raw.bytes)
            }
        }
    }

    @Test("HTTP/2 PRIORITY_UPDATE dynamically reprioritizes congested flow-control flush order")
    func http2PriorityUpdateReordersFlush() throws {
        // Drive server with default 65,535-byte connection window so both streams congest cleanly.
        var server = HTTP2Connection()
        var w = HTTP2FrameWriter()
        w.writeRaw(HTTP2ConnectionPreface.client)
        w.writeFrame(.settings, payload: [])
        _ = try server.receive(w.drain())
        _ = server.outboundBytes()

        var client = HTTP2ClientConnection()
        _ = client.outboundBytes()

        let s1 = try client.sendRequest(
            HTTPRequest(method: .get, scheme: "https", authority: "ex.test", path: "/slow")
        )
        let s2 = try client.sendRequest(
            HTTPRequest(method: .get, scheme: "https", authority: "ex.test", path: "/urgent")
        )
        client.sendPriorityUpdate(streamID: s1, priority: HTTPPriority(urgency: 7))
        client.sendPriorityUpdate(
            streamID: s2, priority: HTTPPriority(urgency: 0, incremental: true)
        )
        _ = try server.receive(client.outboundBytes())

        // Exhaust the 65,535-byte connection window: s1 drains 65,535 (leaving 4,465 pending),
        // s2 has 70,000 pending.
        let body = [UInt8](repeating: 0x41, count: 70_000)
        try server.respond(to: s1, HTTPResponse(status: .ok), body: body)
        try server.respond(to: s2, HTTPResponse(status: .ok), body: body)
        _ = server.outboundBytes()

        // Re-open connection window by 10,000 bytes: s2 (urgency 0) MUST drain ahead of s1 (urgency 7)!
        var wuWriter = HTTP2FrameWriter()
        wuWriter.writeWindowUpdate(.connection, increment: 10_000)
        _ = try server.receive(wuWriter.drain())
        let waveBytes = server.outboundBytes()
        let decoder = HTTP2FrameDecoder()
        let firstDataStream: HTTP2StreamID? = try waveBytes.withUnsafeBytes { raw in
            var reader = unsafe ByteReader(raw)
            while let frame = try decoder.nextFrame(&reader) {
                if frame.header.type == .data, !frame.payload.isEmpty {
                    return frame.header.streamID
                }
            }
            return nil
        }
        #expect(firstDataStream == s2)
    }

    @Test("HTTP/2 PRIORITY_UPDATE rejects zero target element ID with PROTOCOL_ERROR")
    func http2PriorityUpdateValidation() throws {
        var client = HTTP2ClientConnection()
        var server = HTTP2Connection()
        _ = try server.receive(client.outboundBytes())

        var badWriter = HTTP2FrameWriter()
        badWriter.writeFrame(
            .priorityUpdate, flags: [], streamID: .connection, payload: [0, 0, 0, 0]
        )
        #expect(throws: HTTP2Error.self) {
            _ = try server.receive(badWriter.drain())
        }
    }
}
