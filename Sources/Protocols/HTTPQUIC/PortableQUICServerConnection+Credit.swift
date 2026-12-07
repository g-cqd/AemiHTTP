internal import HTTPCore
internal import HTTPTransport
internal import Synchronization

//
//  PortableQUICServerConnection+Credit.swift
//  HTTPQUIC
//
//  RFC 9000 §4 on the portable server: every STREAM and RESET_STREAM frame is checked against the
//  stream count and flow-control limits the server advertised, credit is returned as the application
//  consumes data, and a stream finished in both directions is freed and its count re-granted with
//  MAX_STREAMS. What a peer can make the server hold is bounded by the advertised windows.
//

extension PortableQUICServerConnection {
    /// The limits the server advertises in its transport parameters and then enforces.
    static let localLimits = QUICTransportParameters()

    /// A STREAM frame accepted on a stream the connection still tracks.
    struct StreamReception {
        let box: PortableQUICStream
        let isNew: Bool
        let ready: [UInt8]
        let reachedFin: Bool
    }

    /// Validates and records a STREAM frame; `nil` means a frame for a stream already finished.
    func receiveStream(
        id sid: QUICStreamID,
        offset: UInt64,
        fin: Bool,
        data: [UInt8],
        state st: inout CoreState
    ) throws(QUICProtocolError) -> StreamReception? {
        let (end, overflow) = offset.addingReportingOverflow(UInt64(data.count))
        guard !overflow, end < 1 << 62 else {
            throw .transport(.frameEncoding, "stream offset past 2^62 - 1")
        }
        var isNew = false
        let box: PortableQUICStream
        if let existing = st.streamBoxes[sid] {
            box = existing
        }
        else {
            guard try st.admitPeerStream(sid) else {
                return nil
            }
            box = makeStreamBox(sid)
            st.streamBoxes[sid] = box
            st.streamReceive[sid] = QUICReceiveCredit(window: Self.receiveWindow(for: sid))
            isNew = true
        }
        guard !st.streamRecvDone.contains(sid) else {
            return nil
        }
        var reassembler = st.streamReassemblers[sid] ?? QUICByteReassembler()
        if let finalSize = reassembler.finOffset {
            guard end <= finalSize, !fin || end == finalSize else {
                throw .transport(.finalSize, "stream final size changed")
            }
        }
        else if fin, end < st.highestReceived(on: sid) {
            throw .transport(.finalSize, "final size below data already received")
        }
        try st.countReceived(on: sid, upTo: end)
        let (ready, reachedFin) = reassembler.insert(offset: offset, data: data, fin: fin)
        st.streamReassemblers[sid] = reassembler
        if reachedFin {
            st.streamRecvDone.insert(sid)
            st.streamReassemblers[sid] = nil
            st.releaseStreamIfFinished(sid)
        }
        return StreamReception(box: box, isNew: isNew, ready: ready, reachedFin: reachedFin)
    }

    /// Validates and records a RESET_STREAM frame; returns the stream to fail, if it was tracked.
    func receiveReset(
        id sid: QUICStreamID,
        finalSize: UInt64,
        state st: inout CoreState
    ) throws(QUICProtocolError) -> PortableQUICStream? {
        guard finalSize < 1 << 62 else {
            throw .transport(.frameEncoding, "final size past 2^62 - 1")
        }
        let box = st.streamBoxes[sid]
        if box == nil {
            guard try st.admitPeerStream(sid) else {
                return nil
            }
            // Reset before any data: nothing will ever be sent on it either.
            st.streamSendDone.insert(sid)
        }
        guard !st.streamRecvDone.contains(sid) else {
            return nil
        }
        if let known = st.streamReassemblers[sid]?.finOffset, known != finalSize {
            throw .transport(.finalSize, "reset final size differs from FIN")
        }
        guard finalSize >= st.highestReceived(on: sid) else {
            throw .transport(.finalSize, "reset final size below data received")
        }
        try st.countReceived(on: sid, upTo: finalSize)
        st.streamRecvDone.insert(sid)
        st.streamReassemblers[sid] = nil
        st.retireReceiveCredit(sid)
        st.releaseStreamIfFinished(sid)
        return box
    }

    /// Returns credit for `count` bytes the application took from stream `sid`.
    func streamConsumed(_ sid: QUICStreamID, _ count: Int) {
        let changed = core.withLock { st -> Bool in
            guard !st.closed, var credit = st.streamReceive[sid] else {
                return false
            }
            let before = credit.consumed
            let raised = credit.consume(UInt64(count))
            st.streamReceive[sid] = credit
            if let raised, !st.streamRecvDone.contains(sid) {
                let frame = QUICFrame.maxStreamData(streamID: sid.rawValue, maximum: raised)
                st.pendingControlFrames.append(frame)
            }
            if let raised = st.connectionReceive.consume(credit.consumed - before) {
                st.pendingControlFrames.append(.maxData(raised))
            }
            return !st.pendingControlFrames.isEmpty
        }
        if changed { try? flushAcks() }
    }

    func makeStreamBox(_ sid: QUICStreamID) -> PortableQUICStream {
        PortableQUICStream(
            id: sid,
            direction: sid.isBidirectional ? .bidirectional : .unidirectional,
            send: { [weak self] id, bytes, fin in
                guard let self else { throw TransportError.closed }
                try sendStreamData(streamID: id, bytes: bytes, fin: fin)
            },
            reset: { [weak self] id, code in
                self?.sendResetStream(streamID: id, errorCode: code)
            },
            consumed: { [weak self] id, count in
                self?.streamConsumed(id, count)
            }
        )
    }

    static func receiveWindow(for sid: QUICStreamID) -> UInt64 {
        if sid.isUnidirectional {
            return localLimits.initialMaxStreamDataUni
        }
        return sid.isClientInitiated
            ? localLimits.initialMaxStreamDataBidiRemote : localLimits.initialMaxStreamDataBidiLocal
    }
}

extension PortableQUICServerConnection.CoreState {
    func highestReceived(on sid: QUICStreamID) -> UInt64 {
        streamReceive[sid]?.highestReceived ?? 0
    }

    /// Charges data reaching `end` on `sid` to the stream's window and the connection's.
    mutating func countReceived(on sid: QUICStreamID, upTo end: UInt64) throws(QUICProtocolError) {
        let window = PortableQUICServerConnection.receiveWindow(for: sid)
        var credit = streamReceive[sid] ?? QUICReceiveCredit(window: window)
        let added = try credit.receive(upTo: end)
        _ = try connectionReceive.receive(upTo: connectionReceive.highestReceived + added)
        streamReceive[sid] = credit
    }

    /// Admits a stream the peer used for the first time; `false` means it was already finished.
    mutating func admitPeerStream(_ sid: QUICStreamID) throws(QUICProtocolError) -> Bool {
        if sid.isServerInitiated {
            guard !sid.isUnidirectional else {
                throw .transport(.streamState, "peer sent on a send-only stream")
            }
            guard sid.rawValue < nextServerBidi else {
                throw .transport(.streamState, "peer sent on a stream not yet opened")
            }
            return false
        }
        let index = sid.rawValue >> 2
        let previousCount =
            sid.isBidirectional ? peerBidiStreams.openCount : peerUniStreams.openCount
        let opening =
            sid.isBidirectional
            ? try peerBidiStreams.open(index: index) : try peerUniStreams.open(index: index)
        switch opening {
            case .opened:
                // §3.2: using index n opens every lower index; remember the ones not seen yet.
                for lower in previousCount ..< index {
                    implicitlyOpened.insert(QUICStreamID((lower << 2) | (sid.rawValue & 0x3)))
                }
                return true
            case .alreadyOpen:
                return implicitlyOpened.remove(sid) != nil
        }
    }

    /// Frees a stream finished in both directions and re-grants its count to the peer.
    mutating func releaseStreamIfFinished(_ sid: QUICStreamID) {
        let receiveDone =
            sid.isServerInitiated && sid.isUnidirectional || streamRecvDone.contains(sid)
        let sendDone = sid.isClientInitiated && sid.isUnidirectional || streamSendDone.contains(sid)
        guard receiveDone, sendDone else {
            return
        }
        streamBoxes[sid] = nil
        streamReassemblers[sid] = nil
        streamSendOffset[sid] = nil
        streamRecvDone.remove(sid)
        streamSendDone.remove(sid)
        retireReceiveCredit(sid)
        guard sid.isClientInitiated else {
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
    mutating func retireReceiveCredit(_ sid: QUICStreamID) {
        guard let credit = streamReceive.removeValue(forKey: sid) else {
            return
        }
        if let raised = connectionReceive.consume(credit.highestReceived - credit.consumed) {
            pendingControlFrames.append(.maxData(raised))
        }
    }
}
