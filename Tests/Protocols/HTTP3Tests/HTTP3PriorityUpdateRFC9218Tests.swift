import HTTPCore
import Testing

@testable import HTTP3

@Suite("RFC 9218 — HTTP/3 PRIORITY_UPDATE Frames")
struct HTTP3PriorityUpdateRFC9218Tests {
    @Test(
        "HTTP/3 PRIORITY_UPDATE (0xF0700) updates stream priority on control stream and validates ID"
    )
    func http3PriorityUpdateControlStream() throws {
        var client = HTTP3ClientConnection()
        var server = HTTP3Connection()

        let ctrlID = QUICStreamID(2)
        server.registerStream(ctrlID, direction: .unidirectional)
        for action in client.outbound() {
            if case .openUniStream(.control, let preamble) = action {
                _ = try server.receive(ctrlID, preamble, fin: false)
            }
        }

        let reqID = QUICStreamID(0)
        server.registerStream(reqID, direction: .bidirectional)
        try client.sendRequest(
            streamID: reqID,
            request: HTTPRequest(method: .get, scheme: "https", authority: "ex.test", path: "/a")
        )
        client.sendPriorityUpdate(
            streamID: reqID,
            priority: HTTPPriority(urgency: 1, incremental: true)
        )
        for action in client.outbound() {
            switch action {
                case .send(.role(.control), let bytes, let fin):
                    _ = try server.receive(ctrlID, bytes, fin: fin)
                case .send(.id(let sid), let bytes, let fin):
                    _ = try server.receive(sid, bytes, fin: fin)
                default:
                    break
            }
        }
        #expect(server.updatedPriority(of: reqID) == HTTPPriority(urgency: 1, incremental: true))

        // Invalid target stream ID (unidirectional stream 2, not divisible by 4) -> H3_ID_ERROR
        var badPayload: [UInt8] = []
        QUICVarint.encode(2, into: &badPayload)
        let badFrame = HTTP3FrameWriter.frame(.priorityUpdateRequest, payload: badPayload)
        #expect(throws: HTTP3Error.self) {
            _ = try server.receive(ctrlID, badFrame, fin: false)
        }
    }
}
