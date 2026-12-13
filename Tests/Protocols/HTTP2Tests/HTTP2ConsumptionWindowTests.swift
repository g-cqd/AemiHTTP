//
//  HTTP2ConsumptionWindowTests.swift
//  HTTP2Tests
//
//  RFC 9113 §6.9 — consumption-gated receive-window replenishment (2026-07-31 audit, F2/F4; ADR 0006).
//
//  The defect: the engine credited both receive windows the instant DATA *arrived*, on every path. For
//  a buffered request that is fine — `streams.totalBufferedBody` bounds the connection independently —
//  but a streaming route and an RFC 8441 tunnel have no such aggregate, so the peer could run
//  arbitrarily far ahead of a handler that never consumed. These tests pin the fix from the wire's
//  point of view: no WINDOW_UPDATE without a consumption report, the peer stalling at exactly the
//  advertised window, credit surviving a stream's retirement — and the buffered path's cadence
//  unchanged.
//
//  Sans-I/O and fully deterministic: every frame is fed by hand and every WINDOW_UPDATE read back off
//  the wire, so there is no timing in the suite at all.
//

import HPACK
import HTTPCore
import Testing

@testable import HTTP2

@Suite("RFC 9113 §6.9 — consumption-gated receive windows")
struct HTTP2ConsumptionWindowTests {
    private static let streaming: @Sendable (HTTPRequest) -> Bool = { _ in true }

    // MARK: The preface raises the connection window

    @Test("the preface raises the connection window with a stream-0 WINDOW_UPDATE (§6.9.2)")
    func prefaceRaisesConnectionWindow() {
        let limits = HTTPLimits(connectionReceiveWindow: 1 << 20)
        var connection = HTTP2Connection(limits: limits)
        let updates = H2Window.windowUpdates(connection.outboundBytes())
        // §6.9.2 fixes the connection window's initial value at 65,535 and SETTINGS cannot change it,
        // so the ONLY way to advertise a larger one is this stream-0 WINDOW_UPDATE for the delta.
        #expect(updates == [H2Window.Update(streamID: .connection, increment: (1 << 20) - 65_535)])
        #expect(connection.connectionReceiveWindow == 1 << 20)
    }

    @Test("a connection window at the protocol floor needs no preface WINDOW_UPDATE (§6.9.2)")
    func prefaceOmitsWindowUpdateAtFloor() {
        var connection = HTTP2Connection(limits: HTTPLimits(connectionReceiveWindow: 65_535))
        #expect(H2Window.windowUpdates(connection.outboundBytes()).isEmpty)
    }

    // MARK: A streaming route is gated

    @Test("a streaming route emits NO WINDOW_UPDATE until consumption is reported (audit F4)")
    func streamingWithholdsWindowUntilConsumed() throws {
        var connection = try H2Window.gated()
        _ = try connection.receive(H2Wire.openStream(streamID: 1))
        _ = connection.outboundBytes()

        // Send a full window's worth in frame-sized pieces. Under arrival-replenish this alone produced
        // several WINDOW_UPDATEs; gated, it must produce none — the handler has taken nothing.
        for _ in 0 ..< (H2Window.streamWindow / H2Window.frame) {
            _ = try connection.receive(H2Window.dataFrame(streamID: 1, count: H2Window.frame))
        }
        #expect(H2Window.windowUpdates(connection.outboundBytes()).isEmpty)
        #expect(connection.outstandingReceiveCredit == H2Window.streamWindow)
        #expect(connection.outstandingReceiveCredit(of: HTTP2StreamID(1)) == H2Window.streamWindow)
    }

    @Test("the peer stalls at exactly the advertised stream window with no consumption (§6.9)")
    func peerStallsAtTheAdvertisedWindow() throws {
        var connection = try H2Window.gated()
        _ = try connection.receive(H2Wire.openStream(streamID: 1))
        for _ in 0 ..< (H2Window.streamWindow / H2Window.frame) {
            _ = try connection.receive(H2Window.dataFrame(streamID: 1, count: H2Window.frame))
        }
        // Exactly the window has been admitted and none of it consumed. A conforming peer is stalled
        // here; a non-conforming one that sends one octet more is refused with the §6.9 stream error.
        H2Wire.expectStreamError(
            .flowControlError,
            on: 1,
            feeding: H2Window.dataFrame(streamID: 1, count: 1),
            connection: &connection
        )
    }

    @Test(
        "while the peer still has window, credit batches to the half-window (§6.9)",
        arguments: [4 * H2Window.frame, 8 * H2Window.frame, 16 * H2Window.frame])
    func creditBatchesWhileThePeerHasWindow(streamWindow: Int) throws {
        // The connection window is 4x the stream window, so only the stream dimension is in play.
        var connection = try H2Window.gated(
            streamWindow: streamWindow, connectionWindow: 4 * streamWindow
        )
        _ = try connection.receive(H2Wire.openStream(streamID: 1))
        _ = connection.outboundBytes()

        // Offer only a quarter of the window and consume it. The peer still holds three quarters, so
        // there is no liveness pressure, and a quarter is short of the half-window batch: nothing goes
        // out. Batching is what bounds the WINDOW_UPDATE frame count on a long upload.
        let quarter = streamWindow / 4
        _ = try connection.receive(H2Window.dataFrames(streamID: 1, total: quarter))
        connection.replenishReceiveWindow(HTTP2StreamID(1), consumed: quarter)
        #expect(H2Window.windowUpdates(connection.outboundBytes()).isEmpty)

        // A second quarter takes the accrued credit to exactly half: now it is released, as one frame
        // carrying the whole batch rather than two.
        _ = try connection.receive(H2Window.dataFrames(streamID: 1, total: quarter))
        connection.replenishReceiveWindow(HTTP2StreamID(1), consumed: quarter)
        let updates = H2Window.windowUpdates(connection.outboundBytes())
        #expect(updates == [H2Window.Update(streamID: HTTP2StreamID(1), increment: 2 * quarter)])
        #expect(connection.outstandingReceiveCredit == 0)
    }

    @Test("a peer under half its window is credited at once, not held for the batch (§6.9)")
    func creditIsReleasedEarlyWhenThePeerIsStalled() throws {
        // The liveness rule. Batching assumes credit accrues as fast as the window drains — which stops
        // holding the moment another stream sits on part of the connection window, because the accrued
        // counter then never reaches half and the peer waits forever on credit already earned. So a peer
        // under half its window is paid immediately.
        var connection = try H2Window.gated(streamWindow: 4 * H2Window.frame)
        _ = try connection.receive(H2Wire.openStream(streamID: 1))
        _ = try connection.receive(H2Window.dataFrames(streamID: 1, total: 4 * H2Window.frame))
        _ = connection.outboundBytes()

        // The stream window is fully spent (the gated steady state), so one frame's worth of
        // consumption — far short of the half-window batch — goes out on its own.
        connection.replenishReceiveWindow(HTTP2StreamID(1), consumed: H2Window.frame)
        let updates = H2Window.windowUpdates(connection.outboundBytes())
        #expect(
            updates.contains(H2Window.Update(streamID: HTTP2StreamID(1), increment: H2Window.frame))
        )
    }

    @Test("the connection WINDOW_UPDATE precedes the stream's when both cross together (§6.9)")
    func connectionWindowUpdatePrecedesTheStream() throws {
        // Equal windows, so one consumption report crosses both halves at once. The order is the one
        // arrival-replenish always produced (connection first) and the refactor must preserve it.
        var connection = try H2Window.gated(
            streamWindow: 4 * H2Window.frame, connectionWindow: 4 * H2Window.frame
        )
        _ = try connection.receive(H2Wire.openStream(streamID: 1))
        _ = try connection.receive(H2Window.dataFrames(streamID: 1, total: 4 * H2Window.frame))
        _ = connection.outboundBytes()

        connection.replenishReceiveWindow(HTTP2StreamID(1), consumed: 2 * H2Window.frame)
        let updates = H2Window.windowUpdates(connection.outboundBytes())
        #expect(
            updates == [
                H2Window.Update(streamID: .connection, increment: 2 * H2Window.frame),
                H2Window.Update(streamID: HTTP2StreamID(1), increment: 2 * H2Window.frame)
            ]
        )
    }

    @Test("over-reported consumption is clamped to what the stream actually owes (§6.9)")
    func overReportedConsumptionIsClamped() throws {
        var connection = try H2Window.gated()
        _ = try connection.receive(H2Wire.openStream(streamID: 1))
        _ = try connection.receive(H2Window.dataFrame(streamID: 1, count: H2Window.frame))
        _ = connection.outboundBytes()
        // A driver must not be able to manufacture window: crediting far past the debit is clamped.
        connection.replenishReceiveWindow(HTTP2StreamID(1), consumed: 1 << 30)
        #expect(connection.outstandingReceiveCredit == 0)
        let credited = H2Window.windowUpdates(connection.outboundBytes())
            .map(\.increment)
            .reduce(0, +)
        #expect(credited <= H2Window.frame * 2)  // at most the stream + connection frame, once each
    }

    // MARK: A tunnel is gated

    @Test("a tunnel replenishes only on reported consumption (RFC 8441 §5, audit F2)")
    func tunnelIsConsumptionGated() throws {
        var settings = HTTP2Settings()
        settings.enableConnectProtocol = true
        settings.initialWindowSize = H2Window.streamWindow
        var connection = try H2Window.gated(localSettings: settings, streamsBody: false)
        _ = try connection.receive(
            H2Wire.headers(
                streamID: 1,
                fields: H2Wire.requestFields(method: "CONNECT", path: "/chat")
                    + [HPACKField(name: ":protocol", value: "websocket")],
                endStream: false
            )
        )
        try connection.acceptTunnel(HTTP2StreamID(1))
        _ = connection.outboundBytes()

        for _ in 0 ..< 4 {
            _ = try connection.receive(H2Window.dataFrame(streamID: 1, count: H2Window.frame))
        }
        // Tunnel DATA is never buffered as a request body and never bounded by the body limit, so
        // arrival-replenish left it with no bound at all. Gated, the window stays shut until consumed.
        #expect(H2Window.windowUpdates(connection.outboundBytes()).isEmpty)
        #expect(connection.outstandingReceiveCredit == 4 * H2Window.frame)

        connection.replenishReceiveWindow(HTTP2StreamID(1), consumed: 4 * H2Window.frame)
        #expect(connection.outstandingReceiveCredit == 0)
        #expect(!(H2Window.windowUpdates(connection.outboundBytes()).isEmpty))
    }

    // MARK: Retirement returns credit to the connection

    @Test("releaseReceiveWindow returns a retired stream's credit to the CONNECTION window only")
    func releaseReturnsConnectionCreditOnly() throws {
        // A connection window small enough that a single release crosses its half — so the effect is
        // observable as a frame, not just as internal state.
        var connection = try H2Window.gated(connectionWindow: 4 * H2Window.frame)
        _ = try connection.receive(H2Wire.openStream(streamID: 1))
        _ = try connection.receive(H2Window.dataFrames(streamID: 1, total: 2 * H2Window.frame))
        _ = connection.outboundBytes()

        connection.releaseReceiveWindow(of: HTTP2StreamID(1))
        let updates = H2Window.windowUpdates(connection.outboundBytes())
        #expect(updates == [H2Window.Update(streamID: .connection, increment: 2 * H2Window.frame)])
        #expect(connection.outstandingReceiveCredit == 0)
        #expect(connection.outstandingReceiveCredit(of: HTTP2StreamID(1)) == 0)
        #expect(connection.isStreamOpen(HTTP2StreamID(1)))  // released, not retired
        // Idempotent — a second release finds nothing outstanding and emits nothing.
        connection.releaseReceiveWindow(of: HTTP2StreamID(1))
        #expect(H2Window.windowUpdates(connection.outboundBytes()).isEmpty)
    }

    @Test(
        "RST_STREAM mid-upload hands the stream's credit back to the connection window (§6.9.1)",
        arguments: [HTTP2ErrorCode.cancel, .internalError, .enhanceYourCalm])
    func resetReturnsConnectionCredit(code: HTTP2ErrorCode) throws {
        var connection = try H2Window.gated(connectionWindow: 4 * H2Window.frame)
        _ = try connection.receive(H2Wire.openStream(streamID: 1))
        _ = try connection.receive(H2Window.dataFrames(streamID: 1, total: 2 * H2Window.frame))
        _ = connection.outboundBytes()

        _ = try connection.receive(H2Wire.rstStream(streamID: 1, code: code))
        // Without this the peer could shrink the shared connection window to nothing by resetting a
        // succession of half-sent uploads, stalling every later stream on the connection.
        #expect(connection.outstandingReceiveCredit == 0)
        #expect(!connection.isStreamOpen(HTTP2StreamID(1)))
        let returned = H2Window.Update(streamID: .connection, increment: 2 * H2Window.frame)
        #expect(H2Window.windowUpdates(connection.outboundBytes()).contains(returned))
    }

    // MARK: Formal TLA+ conservation & anti-stall regression guards

    @Test(
        "stream-scoped flowControlError on gated DATA returns credit to the connection window (§6.9.1)"
    )
    func streamFlowControlErrorReturnsConnectionCredit() throws {
        var connection = try H2Window.gated(
            streamWindow: 2 * H2Window.frame,
            connectionWindow: 4 * H2Window.frame
        )
        _ = try connection.receive(H2Wire.openStream(streamID: 1))
        _ = try connection.receive(H2Window.dataFrames(streamID: 1, total: 2 * H2Window.frame))
        _ = connection.outboundBytes()
        #expect(connection.outstandingReceiveCredit == 2 * H2Window.frame)

        // One extra byte exceeds stream 1's window (stream-scoped FLOW_CONTROL_ERROR); stream 1 is
        // reset, the connection stays alive, and its 2-frame credit must return to the connection window.
        H2Wire.expectStreamError(
            .flowControlError,
            on: 1,
            feeding: H2Window.dataFrame(streamID: 1, count: 1),
            connection: &connection
        )
        #expect(connection.outstandingReceiveCredit == 0)
        #expect(!connection.isStreamOpen(HTTP2StreamID(1)))
        #expect(connection.connectionReceiveWindow == 4 * H2Window.frame)
    }

    @Test(
        "stream-scoped route body limit error on streaming DATA returns credit to the connection window"
    )
    func streamingBodyLimitErrorReturnsConnectionCredit() throws {
        let limits = HTTPLimits(
            maxBodySize: 2 * H2Window.frame,
            streamReceiveWindow: 4 * H2Window.frame,
            connectionReceiveWindow: 4 * H2Window.frame
        )
        var settings = HTTP2Settings()
        settings.initialWindowSize = 4 * H2Window.frame
        let policy = RequestBodyPolicy(isStreaming: true)
        var connection = try H2Wire.handshaked(
            localSettings: settings,
            limits: limits
        ) { _, _ in policy }
        _ = try connection.receive(H2Wire.openStream(streamID: 1))
        _ = try connection.receive(H2Window.dataFrames(streamID: 1, total: 2 * H2Window.frame))
        _ = connection.outboundBytes()
        #expect(connection.outstandingReceiveCredit == 2 * H2Window.frame)

        // Next chunk exceeds maxBodySize (stream-scoped ENHANCE_YOUR_CALM) before returning the record
        // to the table — must still return the 2 frames of outstanding connection credit.
        H2Wire.expectStreamError(
            .enhanceYourCalm,
            on: 1,
            feeding: H2Window.dataFrame(streamID: 1, count: 1),
            connection: &connection
        )
        #expect(connection.outstandingReceiveCredit == 0)
        #expect(!connection.isStreamOpen(HTTP2StreamID(1)))
    }

    @Test("malformed trailers on a streaming upload return credit to the connection window")
    func malformedTrailersReturnConnectionCredit() throws {
        var connection = try H2Window.gated(connectionWindow: 4 * H2Window.frame)
        _ = try connection.receive(H2Wire.openStream(streamID: 1))
        _ = try connection.receive(H2Window.dataFrames(streamID: 1, total: 2 * H2Window.frame))
        _ = connection.outboundBytes()
        #expect(connection.outstandingReceiveCredit == 2 * H2Window.frame)

        // Uppercase trailer name is a stream-scoped PROTOCOL_ERROR (§8.2.1); must return credit.
        let badTrailer = H2Wire.headers(
            streamID: 1,
            fields: [HPACKField(name: "Bad-Trailer", value: "1")],
            endStream: true
        )
        H2Wire.expectStreamError(
            .protocolError,
            on: 1,
            feeding: badTrailer,
            connection: &connection
        )
        #expect(connection.outstandingReceiveCredit == 0)
        #expect(!connection.isStreamOpen(HTTP2StreamID(1)))
    }

    @Test("closeTunnel on a closed tunnel returns unconsumed credit to the connection window")
    func closeTunnelReturnsConnectionCredit() throws {
        var settings = HTTP2Settings()
        settings.enableConnectProtocol = true
        settings.initialWindowSize = H2Window.streamWindow
        var connection = try H2Window.gated(
            connectionWindow: 4 * H2Window.frame,
            localSettings: settings,
            streamsBody: false
        )
        _ = try connection.receive(
            H2Wire.headers(
                streamID: 1,
                fields: H2Wire.requestFields(method: "CONNECT", path: "/ws")
                    + [HPACKField(name: ":protocol", value: "websocket")],
                endStream: false
            )
        )
        try connection.acceptTunnel(HTTP2StreamID(1))
        _ = try connection.receive(H2Window.dataFrame(streamID: 1, count: H2Window.frame))
        _ = try connection.receive(
            H2Wire.data(
                streamID: 1,
                payload: [UInt8](repeating: 0x61, count: H2Window.frame),
                endStream: true
            )
        )
        _ = connection.outboundBytes()
        #expect(connection.outstandingReceiveCredit == 2 * H2Window.frame)

        try connection.closeTunnel(HTTP2StreamID(1))
        #expect(connection.outstandingReceiveCredit == 0)
        #expect(!connection.isStreamOpen(HTTP2StreamID(1)))
        let updates = H2Window.windowUpdates(connection.outboundBytes())
        #expect(
            updates.contains(H2Window.Update(streamID: .connection, increment: 2 * H2Window.frame)))
    }

    @Test(
        "debiting below half window flushes previously accrued connection credit (TLA+ anti-stall)")
    func debitBelowHalfWindowFlushesAccruedConnectionCredit() throws {
        // Exact 5-step trace surfaced by HTTP2FlowControl.tla (ConnCap=4, StreamCap=2):
        // 1 frame received + consumed accrues below half; 2 more frames drive remaining to 1 (< 4/2),
        // which must immediately flush the 1-frame accrued credit instead of letting it sit stranded.
        var connection = try H2Window.gated(
            streamWindow: 2 * H2Window.frame,
            connectionWindow: 4 * H2Window.frame
        )
        _ = try connection.receive(H2Wire.openStream(streamID: 1))
        _ = connection.outboundBytes()

        _ = try connection.receive(H2Window.dataFrame(streamID: 1, count: H2Window.frame))
        connection.replenishReceiveWindow(HTTP2StreamID(1), consumed: H2Window.frame)
        let beforeDebit = H2Window.windowUpdates(connection.outboundBytes())
        #expect(!beforeDebit.contains { $0.streamID == .connection })

        // Next 2 frames arrive without consumption, driving connectionReceiveWindow from 3 -> 1 (< 2).
        _ = try connection.receive(H2Window.dataFrames(streamID: 1, total: 2 * H2Window.frame))
        let updates = H2Window.windowUpdates(connection.outboundBytes())
        #expect(updates.contains(H2Window.Update(streamID: .connection, increment: H2Window.frame)))
        #expect(connection.connectionReceiveWindow == 2 * H2Window.frame)
    }

    @Test(
        "SETTINGS_INITIAL_WINDOW_SIZE overflow is atomic and emits zero partial DATA frames (§6.9.2)"
    )
    func settingsInitialWindowOverflowEmitsNoPartialData() throws {
        var connection = try H2Wire.handshaked()
        // Shrink peer initial window to 0 so stream 1 queues pending response DATA.
        _ = try connection.receive(H2Wire.settings([(id: 0x04, value: 0)]))
        _ = try connection.receive(H2Wire.headers(streamID: 1, fields: H2Wire.requestFields()))
        _ = try connection.receive(H2Wire.headers(streamID: 3, fields: H2Wire.requestFields()))
        try connection.respond(
            to: HTTP2StreamID(1),
            HTTPResponse(status: .ok),
            body: [UInt8](repeating: 0x41, count: 16)
        )
        // Push stream 3's send window to Int32.max so ANY positive SETTINGS increase overflows it.
        _ = try connection.receive(
            H2Wire.frame(.windowUpdate, streamID: 3, payload: [0x7F, 0xFF, 0xFF, 0xFF])
        )
        _ = connection.outboundBytes()

        // Increasing SETTINGS_INITIAL_WINDOW_SIZE by +100 would unblock stream 1, but overflows
        // stream 3 — must reject atomically with FLOW_CONTROL_ERROR without emitting DATA for stream 1.
        let overflowSettings = H2Wire.settings([(id: 0x04, value: 100)])
        do {
            _ = try connection.receive(overflowSettings)
            Issue.record(
                "expected connection flowControlError on SETTINGS_INITIAL_WINDOW_SIZE overflow"
            )
        }
        catch {
            #expect(error.code == .flowControlError)
        }
        let emitted = H2Wire.frames(in: connection.outboundBytes())
        #expect(!emitted.contains { $0.header.type == .data })
    }

    // MARK: The buffered path is unchanged

    @Test("a buffered route's WINDOW_UPDATE cadence is byte-identical to arrival-replenish")
    func bufferedCadenceIsUnchanged() throws {
        // The no-regression guard for the debit/credit split: `consumeReceiveWindows` is now
        // `debit + credit`, and a buffered upload must produce the exact same frames it always did —
        // the connection-wide `totalBufferedBody` cap, not the window, is what bounds that path.
        let limits = HTTPLimits(
            streamReceiveWindow: H2Window.streamWindow,
            connectionReceiveWindow: 4 * H2Window.frame
        )
        var settings = HTTP2Settings()
        settings.initialWindowSize = H2Window.streamWindow
        var connection = try H2Wire.handshaked(localSettings: settings, limits: limits)
        _ = try connection.receive(H2Wire.openStream(streamID: 1))
        _ = connection.outboundBytes()

        var observed: [H2Window.Update] = []
        for _ in 0 ..< 8 {
            _ = try connection.receive(H2Window.dataFrame(streamID: 1, count: H2Window.frame))
            observed += H2Window.windowUpdates(connection.outboundBytes())
        }
        // Replayed against the pre-split arithmetic: the connection window (4 frames) crosses its half
        // every 2 frames, the stream window every `streamWindow / 2`. Nothing is withheld — a buffered
        // route never waits on handler consumption.
        #expect(observed.filter { $0.streamID == .connection }.count == 4)
        #expect(observed.map(\.increment).reduce(0, +) >= 8 * H2Window.frame)
        #expect(connection.outstandingReceiveCredit == 0)  // buffered never holds credit
    }
}
