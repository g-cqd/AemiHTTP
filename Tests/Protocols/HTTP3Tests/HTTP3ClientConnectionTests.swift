import HTTP3
import HTTPCore
import Testing

@Suite("HTTP/3 Client Connection (RFC 9114)")
struct HTTP3ClientConnectionTests {
    @Test("back-to-back GET & POST exchange against HTTP3Connection server")
    func backToBackExchange() throws {
        var client = HTTP3ClientConnection()
        var server = HTTP3Connection()

        // Resolve initial unidirectional control/QPACK streams between client (2, 6, 10) and server (3, 7, 11)
        let clientRoleIDs: [HTTP3StreamRole: QUICStreamID] = [
            .control: QUICStreamID(2), .qpackEncoder: QUICStreamID(6),
            .qpackDecoder: QUICStreamID(10)
        ]
        let serverRoleIDs: [HTTP3StreamRole: QUICStreamID] = [
            .control: QUICStreamID(3), .qpackEncoder: QUICStreamID(7),
            .qpackDecoder: QUICStreamID(11)
        ]

        func pumpClientToServer() throws -> [HTTP3Connection.Event] {
            var events: [HTTP3Connection.Event] = []
            for action in client.outbound() {
                switch action {
                    case .openUniStream(let role, let preamble):
                        events.append(
                            contentsOf: try server.receive(
                                try #require(clientRoleIDs[role]), preamble, fin: false
                            )
                        )
                    case .send(let target, let bytes, let fin):
                        let id: QUICStreamID =
                            switch target {
                                case .id(let sid):
                                    sid
                                case .role(let role):
                                    try #require(clientRoleIDs[role])
                            }
                        events.append(contentsOf: try server.receive(id, bytes, fin: fin))
                    default:
                        break
                }
            }
            return events
        }

        func pumpServerToClient() throws -> [HTTP3ClientConnection.Event] {
            var events: [HTTP3ClientConnection.Event] = []
            for action in server.outbound() {
                switch action {
                    case .openUniStream(let role, let preamble):
                        events.append(
                            contentsOf: try client.receive(
                                streamID: try #require(serverRoleIDs[role]),
                                bytes: preamble,
                                fin: false
                            )
                        )
                    case .send(let target, let bytes, let fin):
                        let id: QUICStreamID =
                            switch target {
                                case .id(let sid):
                                    sid
                                case .role(let role):
                                    try #require(serverRoleIDs[role])
                            }
                        events.append(
                            contentsOf: try client.receive(streamID: id, bytes: bytes, fin: fin)
                        )
                    default:
                        break
                }
            }
            return events
        }

        // Initial SETTINGS handshake
        _ = try pumpClientToServer()
        _ = try pumpServerToClient()

        // Client sends two concurrent requests on client bidi stream IDs 0 and 4
        let req1 = HTTPRequest(
            method: .get, scheme: "https", authority: "example.com", path: "/alpha"
        )
        let req2 = HTTPRequest(
            method: .post, scheme: "https", authority: "example.com", path: "/beta"
        )
        try client.sendRequest(streamID: QUICStreamID(0), request: req1, body: [], endStream: true)
        try client.sendRequest(
            streamID: QUICStreamID(4), request: req2, body: Array("h3-body".utf8), endStream: true
        )

        let serverEvents = try pumpClientToServer()
        #expect(serverEvents.count == 2)
        for ev in serverEvents {
            guard case .request(let sid, let req, let body) = ev else { continue }
            if sid == QUICStreamID(0) {
                #expect(req.path == "/alpha")
                try server.respond(to: sid, HTTPResponse(status: .ok), body: Array("h3-one".utf8))
            }
            else if sid == QUICStreamID(4) {
                #expect(req.path == "/beta")
                #expect(body == Array("h3-body".utf8))
                try server.respond(
                    to: sid, HTTPResponse(status: .created), body: Array("h3-two".utf8)
                )
            }
        }

        let clientEvents = try pumpServerToClient()
        var statuses: [QUICStreamID: HTTPStatus] = [:]
        var bodies: [QUICStreamID: [UInt8]] = [:]
        var ended: Set<QUICStreamID> = []
        for ev in clientEvents {
            switch ev {
                case .responseHead(let sid, let status, _):
                    statuses[sid] = status
                case .responseData(let sid, let bytes):
                    bodies[sid, default: []].append(contentsOf: bytes)
                case .responseEnd(let sid):
                    ended.insert(sid)
                default:
                    break
            }
        }
        #expect(statuses[QUICStreamID(0)] == .ok)
        #expect(statuses[QUICStreamID(4)] == .created)
        #expect(bodies[QUICStreamID(0)] == Array("h3-one".utf8))
        #expect(bodies[QUICStreamID(4)] == Array("h3-two".utf8))
        #expect(ended == [QUICStreamID(0), QUICStreamID(4)])
    }

    @Test("server GOAWAY marks connection draining and prevents new streams")
    func serverGoAway() throws {
        var client = HTTP3ClientConnection()
        var server = HTTP3Connection()

        let cControl = QUICStreamID(2)
        let sControl = QUICStreamID(3)
        for action in client.outbound() {
            if case .openUniStream(.control, let bytes) = action {
                _ = try server.receive(cControl, bytes, fin: false)
            }
        }
        server.beginGracefulShutdown()
        var sawGoAway = false
        for action in server.outbound() {
            switch action {
                case .openUniStream(.control, let bytes):
                    for ev in try client.receive(streamID: sControl, bytes: bytes, fin: false) {
                        if case .goAway = ev { sawGoAway = true }
                    }
                case .send(.role(.control), let bytes, let fin):
                    for ev in try client.receive(streamID: sControl, bytes: bytes, fin: fin) {
                        if case .goAway = ev { sawGoAway = true }
                    }
                default:
                    break
            }
        }
        #expect(sawGoAway)
        #expect(!client.canOpenStream)
    }
}
