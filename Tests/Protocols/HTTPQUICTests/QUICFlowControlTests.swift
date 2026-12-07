import HTTPQUIC
import Testing

@Suite("QUIC flow control and stream credit (RFC 9000 §4)")
struct QUICFlowControlTests {
    // MARK: - Receive credit (§4.1, §4.2)

    @Test("Data up to the advertised limit is accepted; one byte past it is FLOW_CONTROL_ERROR")
    func receiveCreditEnforcesTheAdvertisedLimit() throws {
        var credit = QUICReceiveCredit(window: 1_000)
        #expect(try credit.receive(upTo: 1_000) == 1_000)
        #expect(throws: QUICProtocolError.transport(.flowControl, "flow-control limit exceeded")) {
            try credit.receive(upTo: 1_001)
        }
    }

    @Test("Retransmitted or reordered data below the highest offset adds no new credit use")
    func receiveCreditCountsOnlyNewHighestOffsets() throws {
        var credit = QUICReceiveCredit(window: 1_000)
        #expect(try credit.receive(upTo: 600) == 600)
        #expect(try credit.receive(upTo: 300) == 0)
        #expect(try credit.receive(upTo: 700) == 100)
        #expect(credit.highestReceived == 700)
    }

    @Test("The limit is re-advertised only once the application consumed half the window")
    func receiveCreditGrowsWithConsumptionNotReception() throws {
        var credit = QUICReceiveCredit(window: 1_000)
        _ = try credit.receive(upTo: 1_000)
        #expect(credit.consume(499) == nil)
        #expect(credit.consume(1) == 1_500)
        #expect(credit.limit == 1_500)
        #expect(credit.consume(100) == nil)
    }

    @Test("Received bytes do not raise the limit while the application has not consumed them")
    func receiveCreditAppliesBackpressure() throws {
        var credit = QUICReceiveCredit(window: 1_000)
        _ = try credit.receive(upTo: 1_000)
        #expect(credit.limit == 1_000)
        #expect(throws: QUICProtocolError.self) { try credit.receive(upTo: 1_500) }
    }

    @Test("Consuming more than was received is clamped and cannot inflate the window")
    func receiveCreditClampsOverConsumption() throws {
        var credit = QUICReceiveCredit(window: 1_000)
        _ = try credit.receive(upTo: 100)
        _ = credit.consume(10_000)
        #expect(credit.consumed == 100)
        #expect(credit.limit == 1_000)
    }

    @Test("A final size beyond the limit, or an offset past UInt62, is rejected")
    func receiveCreditRejectsImpossibleOffsets() {
        var credit = QUICReceiveCredit(window: 1_000)
        #expect(throws: QUICProtocolError.self) { try credit.receive(upTo: 1 << 62) }
        #expect(throws: QUICProtocolError.self) { try credit.receive(upTo: .max) }
    }

    // MARK: - Peer stream credit (§4.6)

    @Test("Streams below the advertised count open; the next index is STREAM_LIMIT_ERROR")
    func peerStreamCreditEnforcesTheCount() throws {
        var credit = QUICPeerStreamCredit(window: 3)
        #expect(try credit.open(index: 0) == .opened)
        #expect(try credit.open(index: 2) == .opened)
        #expect(throws: QUICProtocolError.transport(.streamLimit, "stream limit exceeded")) {
            try credit.open(index: 3)
        }
    }

    @Test("A stream index already opened and then closed is reported closed, never reopened")
    func peerStreamCreditDoesNotResurrectClosedStreams() throws {
        var credit = QUICPeerStreamCredit(window: 3)
        #expect(try credit.open(index: 1) == .opened)
        #expect(try credit.open(index: 1) == .alreadyOpen)
        _ = credit.close()
        #expect(try credit.open(index: 0) == .alreadyOpen)
        #expect(credit.openCount == 2)
    }

    @Test("MAX_STREAMS grows as streams close, announced once half the window was released")
    func peerStreamCreditIssuesMaxStreams() throws {
        var credit = QUICPeerStreamCredit(window: 4)
        for index in 0 ..< 4 { _ = try credit.open(index: UInt64(index)) }
        #expect(credit.close() == nil)
        #expect(credit.close() == 6)
        #expect(credit.limit == 6)
        #expect(try credit.open(index: 5) == .opened)
        #expect(throws: QUICProtocolError.self) { try credit.open(index: 6) }
    }

    @Test("A sequential peer never runs out of streams")
    func peerStreamCreditSustainsSequentialRequests() throws {
        var credit = QUICPeerStreamCredit(window: 100)
        var advertised = credit.limit
        for index in 0 ..< 10_000 {
            #expect(UInt64(index) < advertised)
            _ = try credit.open(index: UInt64(index))
            if let raised = credit.close() { advertised = raised }
        }
    }

    @Test("Closing more streams than were opened is ignored")
    func peerStreamCreditIgnoresSpuriousCloses() throws {
        var credit = QUICPeerStreamCredit(window: 2)
        _ = try credit.open(index: 0)
        _ = credit.close()
        #expect(credit.close() == nil)
        #expect(credit.closedCount == 1)
        #expect(throws: QUICProtocolError.self) { try credit.open(index: 3) }
    }

    // MARK: - Send credit (§4.1, §19.9, §19.10, §19.11)

    @Test("Send credit only rises, and consuming it never goes past the peer's limit")
    func sendCreditIsMonotonic() {
        var credit = QUICSendCredit(limit: 100)
        #expect(credit.take(60) == 60)
        #expect(credit.take(60) == 40)
        #expect(credit.available == 0)
        credit.raise(to: 50)
        #expect(credit.limit == 100)
        credit.raise(to: 150)
        #expect(credit.available == 50)
    }
}
