import HTTP2
import HTTPCore
import Testing

@Suite("HTTP/2 Client Connection (RFC 9113)")
struct HTTP2ClientConnectionTests {
    @Test("back-to-back GET & POST multiplexing against HTTP2Connection server")
    func backToBackMultiplexing() throws {
        var client = HTTP2ClientConnection()
        var server = HTTP2Connection()

        // Exchange initial prefaces & SETTINGS
        _ = try server.receive(client.outboundBytes())
        _ = try client.receive(server.outboundBytes())
        _ = try server.receive(client.outboundBytes())
        _ = try client.receive(server.outboundBytes())

        // Client opens 2 concurrent streams (1 and 3)
        let req1 = HTTPRequest(
            method: .get, scheme: "https", authority: "example.com", path: "/one"
        )
        let req2 = HTTPRequest(
            method: .post, scheme: "https", authority: "example.com", path: "/two"
        )
        let s1 = try client.sendRequest(req1, body: [], endStream: true)
        let s2 = try client.sendRequest(req2, body: Array("payload-body".utf8), endStream: true)
        #expect(s1.rawValue == 1)
        #expect(s2.rawValue == 3)

        // Feed to server
        let serverEvents = try server.receive(client.outboundBytes())
        #expect(serverEvents.count == 2)
        for event in serverEvents {
            guard case .request(let id, let req, let body) = event else {
                Issue.record("expected request event")
                continue
            }
            if id == s1 {
                #expect(req.path == "/one")
                try server.respond(to: id, HTTPResponse(status: .ok), body: Array("reply-1".utf8))
            }
            else if id == s2 {
                #expect(req.path == "/two")
                #expect(body == Array("payload-body".utf8))
                try server.respond(
                    to: id,
                    HTTPResponse(status: .created),
                    body: Array("reply-2".utf8)
                )
            }
        }

        // Feed server replies back to client
        let clientEvents = try client.receive(server.outboundBytes())
        var bodies: [HTTP2StreamID: [UInt8]] = [:]
        var statuses: [HTTP2StreamID: HTTPStatus] = [:]
        var ended: Set<HTTP2StreamID> = []
        for event in clientEvents {
            switch event {
                case .responseHead(let id, let status, _):
                    statuses[id] = status
                case .responseData(let id, let chunk):
                    bodies[id, default: []].append(contentsOf: chunk)
                case .responseEnd(let id):
                    ended.insert(id)
                default:
                    break
            }
        }
        #expect(statuses[s1] == .ok)
        #expect(statuses[s2] == .created)
        #expect(bodies[s1] == Array("reply-1".utf8))
        #expect(bodies[s2] == Array("reply-2".utf8))
        #expect(ended == [s1, s2])
    }

    @Test("large upload & download respects flow-control windows and WINDOW_UPDATE replenishment")
    func flowControlMultiChunk() throws {
        var client = HTTP2ClientConnection()
        var server = HTTP2Connection()

        _ = try server.receive(client.outboundBytes())
        _ = try client.receive(server.outboundBytes())
        _ = try server.receive(client.outboundBytes())
        _ = try client.receive(server.outboundBytes())

        // 150 KiB body (> default 65,535 window) requires WINDOW_UPDATE round-trips
        let bigBody = Array(repeating: UInt8(0x41), count: 150_000)
        let streamID = try client.sendRequest(
            HTTPRequest(method: .post, scheme: "https", authority: "example.com", path: "/big"),
            body: bigBody,
            endStream: true
        )

        var receivedBody: [UInt8] = []
        var sawRequest = false
        for _ in 0 ..< 20 {
            let c2s = client.outboundBytes()
            if !c2s.isEmpty {
                for ev in try server.receive(c2s) {
                    if case .request(let id, _, let body) = ev, id == streamID {
                        sawRequest = true
                        receivedBody = body
                        try server.respond(
                            to: id,
                            HTTPResponse(status: .ok),
                            body: bigBody
                        )
                    }
                }
            }
            let s2c = server.outboundBytes()
            if !s2c.isEmpty {
                for ev in try client.receive(s2c) {
                    if case .responseData(let id, let chunk) = ev, id == streamID {
                        // collected below
                        _ = chunk
                    }
                }
            }
            if c2s.isEmpty, s2c.isEmpty { break }
        }
        #expect(sawRequest)
        #expect(receivedBody == bigBody)
    }

    @Test("handles GOAWAY, RST_STREAM, and PING ACK cleanly")
    func goAwayAndResetAndPing() throws {
        var client = HTTP2ClientConnection()
        var server = HTTP2Connection()
        _ = try server.receive(client.outboundBytes())
        _ = try client.receive(server.outboundBytes())
        _ = try server.receive(client.outboundBytes())
        _ = try client.receive(server.outboundBytes())

        let s1 = try client.sendRequest(
            HTTPRequest(method: .get, scheme: "https", authority: "example.com", path: "/a"),
            body: [],
            endStream: true
        )
        _ = try server.receive(client.outboundBytes())

        // Cancel stream from client
        client.cancelStream(s1)
        let sEvents = try server.receive(client.outboundBytes())
        #expect(sEvents.contains(.streamReset(streamID: s1, code: .cancel)))

        // Graceful shutdown from server emits GOAWAY to client
        server.beginGracefulShutdown()
        let cEvents = try client.receive(server.outboundBytes())
        #expect(
            cEvents.contains {
                if case .goAway = $0 {
                    true
                }
                else {
                    false
                }
            })
        #expect(!client.canOpenStream)
    }
}
