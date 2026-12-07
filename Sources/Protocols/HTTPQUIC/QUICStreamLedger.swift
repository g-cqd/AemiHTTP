public import HTTPCore

//
//  QUICStreamLedger.swift
//  HTTPQUIC
//
//  RFC 9000 §2–§4 receive-side bookkeeping for one QUIC connection, the same for either role: which
//  streams the peer may open, how much it may send on each and in total, what the application has
//  read, and which streams are finished and can be forgotten. The connection keeps the stream
//  channels; the ledger tells it when to create and when to drop them, and which MAX_DATA,
//  MAX_STREAM_DATA and MAX_STREAMS frames to send.
//
//  What a peer can make an endpoint hold is bounded by the windows advertised in `limits`.
//

/// Per-connection stream admission, flow-control credit and stream lifetime (RFC 9000 §2–§4).
public struct QUICStreamLedger: Sendable {
    /// The outcome of a STREAM frame.
    public enum Reception: Sendable, Equatable {
        /// A frame for a stream already finished (a late retransmission): nothing to do.
        case ignored
        /// Accepted; `isNew` asks the connection to create the stream's channel first.
        case accepted(isNew: Bool, ready: [UInt8], reachedFin: Bool)
    }

    /// The outcome of a RESET_STREAM frame.
    public enum Reset: Sendable, Equatable {
        /// A reset for a stream already finished receiving: nothing to do.
        case ignored
        /// The stream's receive side ended; the connection fails its channel if it has one.
        case reset
    }

    private let isServer: Bool
    private let limits: QUICTransportParameters
    private var connectionReceive: QUICReceiveCredit
    private var streamReceive: [QUICStreamID: QUICReceiveCredit] = [:]
    private var reassemblers: [QUICStreamID: QUICByteReassembler] = [:]
    private var peerBidiStreams: QUICPeerStreamCredit
    private var peerUniStreams: QUICPeerStreamCredit
    private var localBidiOpened: UInt64 = 0
    private var localUniOpened: UInt64 = 0
    private var live: Set<QUICStreamID> = []
    private var implicitlyOpened: Set<QUICStreamID> = []
    private var receiveDone: Set<QUICStreamID> = []
    private var sendDone: Set<QUICStreamID> = []
    private var pendingControlFrames: [QUICFrame] = []
    private var freed: [QUICStreamID] = []

    /// Creates the ledger of an endpoint that advertised `limits` to its peer.
    public init(isServer: Bool, limits: QUICTransportParameters) {
        self.isServer = isServer
        self.limits = limits
        connectionReceive = QUICReceiveCredit(window: limits.initialMaxData)
        peerBidiStreams = QUICPeerStreamCredit(window: limits.initialMaxStreamsBidi)
        peerUniStreams = QUICPeerStreamCredit(window: limits.initialMaxStreamsUni)
    }

    /// Whether a credit frame is waiting to be sent.
    public var hasControlFrames: Bool { !pendingControlFrames.isEmpty }

    /// The connection-level receive credit.
    public var connectionCredit: QUICReceiveCredit { connectionReceive }

    /// The stream count currently advertised for peer-opened streams of one direction.
    public func peerStreamLimit(bidirectional: Bool) -> UInt64 {
        bidirectional ? peerBidiStreams.limit : peerUniStreams.limit
    }

    /// The receive credit of stream `sid`, while it is tracked.
    public func receiveCredit(of sid: QUICStreamID) -> QUICReceiveCredit? { streamReceive[sid] }

    /// How many streams are tracked.
    public var liveCount: Int { live.count }

    // MARK: - Opening

    /// Registers a stream this endpoint opened.
    public mutating func openLocal(_ sid: QUICStreamID) {
        let count = (sid.rawValue >> 2) + 1
        if sid.isUnidirectional {
            localUniOpened = max(localUniOpened, count)
        }
        else {
            localBidiOpened = max(localBidiOpened, count)
            streamReceive[sid] = QUICReceiveCredit(window: limits.initialMaxStreamDataBidiLocal)
        }
        live.insert(sid)
    }

    private func isPeerInitiated(_ sid: QUICStreamID) -> Bool {
        sid.isClientInitiated == isServer
    }

    /// Admits a stream on its first frame; `false` means it existed and is already finished.
    private mutating func admit(_ sid: QUICStreamID) throws(QUICProtocolError) -> Bool {
        let index = sid.rawValue >> 2
        guard isPeerInitiated(sid) else {
            guard sid.isBidirectional else {
                throw .transport(.streamState, "peer sent on a send-only stream")
            }
            guard index < localBidiOpened else {
                throw .transport(.streamState, "peer sent on a stream not yet opened")
            }
            return false
        }
        let previousCount =
            sid.isBidirectional ? peerBidiStreams.openCount : peerUniStreams.openCount
        let opening =
            sid.isBidirectional
            ? try peerBidiStreams.open(index: index) : try peerUniStreams.open(index: index)
        if opening == .opened {
            // §3.2: using index n opens every lower index; remember the ones not seen yet.
            for lower in previousCount ..< index {
                implicitlyOpened.insert(QUICStreamID((lower << 2) | (sid.rawValue & 0x3)))
            }
        }
        else if implicitlyOpened.remove(sid) == nil {
            return false
        }
        let window =
            sid.isUnidirectional
            ? limits.initialMaxStreamDataUni : limits.initialMaxStreamDataBidiRemote
        streamReceive[sid] = QUICReceiveCredit(window: window)
        live.insert(sid)
        return true
    }

    /// Requires `sid` to be a stream this endpoint can send on (RFC 9000 §19.5, §19.10).
    ///
    /// STOP_SENDING and MAX_STREAM_DATA name such a stream: not receive-only, and if locally
    /// initiated, already opened. A peer-initiated stream they name must fit the count (§4.6).
    public func requireSendSide(_ sid: QUICStreamID) throws(QUICProtocolError) {
        let index = sid.rawValue >> 2
        if isPeerInitiated(sid) {
            guard sid.isBidirectional else {
                throw .transport(.streamState, "frame for a receive-only stream")
            }
            guard index < peerBidiStreams.limit else {
                throw .transport(.streamLimit, "stream limit exceeded")
            }
            return
        }
        let opened = sid.isBidirectional ? localBidiOpened : localUniOpened
        guard index < opened else {
            throw .transport(.streamState, "frame for a stream not yet created")
        }
    }

    // MARK: - Receiving

    /// Validates and records a STREAM frame (RFC 9000 §4.1, §4.5, §19.8).
    public mutating func receiveStream(
        id sid: QUICStreamID,
        offset: UInt64,
        fin: Bool,
        data: [UInt8]
    ) throws(QUICProtocolError) -> Reception {
        let (end, overflow) = offset.addingReportingOverflow(UInt64(data.count))
        guard !overflow, end < 1 << 62 else {
            throw .transport(.frameEncoding, "stream offset past 2^62 - 1")
        }
        var isNew = false
        if !live.contains(sid) {
            guard try admit(sid) else {
                return .ignored
            }
            isNew = true
        }
        guard !receiveDone.contains(sid) else {
            return .ignored
        }
        let window = streamReceive[sid]?.window ?? limits.initialMaxData
        var reassembler = reassemblers[sid] ?? QUICByteReassembler.stream(window: window)
        if let finalSize = reassembler.finOffset {
            guard end <= finalSize, !fin || end == finalSize else {
                throw .transport(.finalSize, "stream final size changed")
            }
        }
        else if fin, end < highestReceived(on: sid) {
            throw .transport(.finalSize, "final size below data already received")
        }
        try countReceived(on: sid, upTo: end)
        let ready: [UInt8]
        let reachedFin: Bool
        do {
            (ready, reachedFin) = try reassembler.accept(offset: offset, data: data, fin: fin)
        }
        catch {
            throw .transport(.internalError, error.reason)
        }
        reassemblers[sid] = reassembler
        if reachedFin {
            finishReceiving(sid)
        }
        return .accepted(isNew: isNew, ready: ready, reachedFin: reachedFin)
    }

    /// Validates and records a RESET_STREAM frame (RFC 9000 §4.5, §19.4).
    public mutating func receiveReset(
        id sid: QUICStreamID,
        finalSize: UInt64
    ) throws(QUICProtocolError) -> Reset {
        guard finalSize < 1 << 62 else {
            throw .transport(.frameEncoding, "final size past 2^62 - 1")
        }
        if !live.contains(sid) {
            guard try admit(sid) else {
                return .ignored
            }
            // Reset before any data: nothing will ever be sent on it either.
            sendDone.insert(sid)
        }
        guard !receiveDone.contains(sid) else {
            return .ignored
        }
        if let known = reassemblers[sid]?.finOffset, known != finalSize {
            throw .transport(.finalSize, "reset final size differs from FIN")
        }
        guard finalSize >= highestReceived(on: sid) else {
            throw .transport(.finalSize, "reset final size below data received")
        }
        try countReceived(on: sid, upTo: finalSize)
        retireReceiveCredit(sid)
        finishReceiving(sid)
        return .reset
    }

    private func highestReceived(on sid: QUICStreamID) -> UInt64 {
        streamReceive[sid]?.highestReceived ?? 0
    }

    /// Charges data reaching `end` on `sid` to the stream's window and the connection's.
    private mutating func countReceived(
        on sid: QUICStreamID,
        upTo end: UInt64
    ) throws(QUICProtocolError) {
        guard var credit = streamReceive[sid] else {
            throw .transport(.streamState, "peer sent on a stream with no receive side")
        }
        let added = try credit.receive(upTo: end)
        _ = try connectionReceive.receive(upTo: connectionReceive.highestReceived + added)
        streamReceive[sid] = credit
    }

    private mutating func finishReceiving(_ sid: QUICStreamID) {
        receiveDone.insert(sid)
        reassemblers[sid] = nil
        releaseIfFinished(sid)
    }

    // MARK: - Consuming and sending

    /// Returns credit for `count` bytes the application took from stream `sid`.
    public mutating func consumed(_ count: Int, on sid: QUICStreamID) {
        guard var credit = streamReceive[sid] else {
            return
        }
        let before = credit.consumed
        let raised = credit.consume(UInt64(count))
        streamReceive[sid] = credit
        if let raised, !receiveDone.contains(sid) {
            pendingControlFrames.append(.maxStreamData(streamID: sid.rawValue, maximum: raised))
        }
        if let raised = connectionReceive.consume(credit.consumed - before) {
            pendingControlFrames.append(.maxData(raised))
        }
    }

    /// Records that this endpoint sent FIN or RESET_STREAM on `sid`.
    public mutating func finishSending(_ sid: QUICStreamID) {
        guard live.contains(sid) else {
            return
        }
        sendDone.insert(sid)
        releaseIfFinished(sid)
    }

    // MARK: - Freeing

    /// Frees a stream finished in both directions and re-grants a peer-opened one's count.
    private mutating func releaseIfFinished(_ sid: QUICStreamID) {
        let sendOnly = sid.isUnidirectional && !isPeerInitiated(sid)
        let receiveOnly = sid.isUnidirectional && isPeerInitiated(sid)
        guard sendOnly || receiveDone.contains(sid), receiveOnly || sendDone.contains(sid) else {
            return
        }
        live.remove(sid)
        reassemblers[sid] = nil
        receiveDone.remove(sid)
        sendDone.remove(sid)
        retireReceiveCredit(sid)
        freed.append(sid)
        guard isPeerInitiated(sid) else {
            return
        }
        let raised = sid.isBidirectional ? peerBidiStreams.close() : peerUniStreams.close()
        if let raised {
            pendingControlFrames.append(
                .maxStreams(bidirectional: sid.isBidirectional, maximum: raised)
            )
        }
    }

    /// Stops tracking a stream's receive credit, counting what the application never read.
    private mutating func retireReceiveCredit(_ sid: QUICStreamID) {
        guard let credit = streamReceive.removeValue(forKey: sid) else {
            return
        }
        if let raised = connectionReceive.consume(credit.highestReceived - credit.consumed) {
            pendingControlFrames.append(.maxData(raised))
        }
    }

    /// Takes the streams freed since the last call, for the connection to forget.
    public mutating func takeFreed() -> [QUICStreamID] {
        defer { freed.removeAll() }
        return freed
    }

    /// Takes up to `limit` pending credit frames, few enough to share a packet.
    public mutating func takeControlFrames(limit: Int = 64) -> [QUICFrame] {
        let batch = Array(pendingControlFrames.prefix(limit))
        pendingControlFrames.removeFirst(batch.count)
        return batch
    }
}
