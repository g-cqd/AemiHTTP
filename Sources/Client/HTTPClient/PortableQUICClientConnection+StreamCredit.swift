internal import HTTPCore
internal import HTTPQUIC
internal import HTTPTLS
internal import HTTPTransport
internal import Synchronization

//
//  PortableQUICClientConnection+StreamCredit.swift
//  HTTPClient
//
//  RFC 9000 §4.6: the client opens a stream only within the count the server advertised, in its
//  transport parameters and then in MAX_STREAMS frames. An opener past the count waits for credit
//  rather than sending a frame the server must answer with STREAM_LIMIT_ERROR.
//

extension PortableQUICClientConnection {
    func openStream(direction: QUICStreamDirection) async -> any QUICStream {
        while true {
            if let stream = tryOpenStream(direction: direction) {
                return stream
            }
            let waiterID = core.withLock { st in
                st.nextStreamOpenWaiterID += 1
                return st.nextStreamOpenWaiterID
            }
            await withTaskCancellationHandler {
                await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
                    let proceed = core.withLock { st in
                        if st.closed || Task.isCancelled || st.streamCredit(direction).available > 0
                        {
                            return true
                        }
                        st.streamOpenWaiters[waiterID] = cont
                        return false
                    }
                    if proceed { cont.resume() }
                }
            } onCancel: {
                core.withLock { $0.streamOpenWaiters.removeValue(forKey: waiterID) }?.resume()
            }
            if Task.isCancelled {
                return Self.failedStream(direction: direction, error: CancellationError())
            }
        }
    }

    /// Opens a stream if the server's credit allows one; a closed connection yields a failed stream.
    private func tryOpenStream(direction: QUICStreamDirection) -> PortableQUICStream? {
        core.withLock { st -> PortableQUICStream? in
            guard !st.closed else {
                return Self.failedStream(direction: direction, error: TransportError.closed)
            }
            let rawID: UInt64
            if direction == .bidirectional {
                guard st.peerBidiStreams.take(1) == 1 else {
                    return nil
                }
                rawID = st.nextClientBidi
                st.nextClientBidi += 4
            }
            else {
                guard st.peerUniStreams.take(1) == 1 else {
                    return nil
                }
                rawID = st.nextClientUni
                st.nextClientUni += 4
            }
            return trackStream(QUICStreamID(rawID), state: &st)
        }
    }

    /// Creates and tracks the channel for stream `sid`, opened by either side.
    func trackStream(_ sid: QUICStreamID, state st: inout CoreState) -> PortableQUICStream {
        let box = PortableQUICStream(
            id: sid,
            direction: sid.isBidirectional ? .bidirectional : .unidirectional,
            send: { [weak self] id, b, f in
                guard let self else { throw TransportError.closed }
                try sendStreamData(streamID: id, bytes: b, fin: f)
            },
            reset: { [weak self] id, code in
                self?.sendResetStream(streamID: id, errorCode: code)
            }
        )
        st.streamBoxes[sid] = box
        st.streamLocalMaxData[sid] = 1 * 1_024 * 1_024
        return box
    }

    private static func failedStream(
        direction: QUICStreamDirection,
        error: any Error
    ) -> PortableQUICStream {
        let box = PortableQUICStream(
            id: QUICStreamID(0),
            direction: direction,
            send: { _, _, _ in throw error },
            reset: { _, _ in
                // Nothing was sent on a stream that never opened.
            }
        )
        box.fail(error)
        return box
    }
}

extension PortableQUICClientConnection.CoreState {
    func streamCredit(_ direction: QUICStreamDirection) -> QUICSendCredit {
        direction == .bidirectional ? peerBidiStreams : peerUniStreams
    }

    /// Applies the server's transport parameters once the handshake completes (RFC 9000 §18.2).
    mutating func applyPeerTransportParameters(
        _ encoded: [UInt8]?
    ) throws(QUICProtocolError) -> [CheckedContinuation<Void, Never>] {
        guard let encoded else {
            throw .transport(.protocolViolation, "missing quic_transport_parameters")
        }
        let params = try QUICTransportParameters.decode(encoded)
        let maximum = QUICPeerStreamCredit.maximumCount
        peerBidiStreams.raise(to: min(params.initialMaxStreamsBidi, maximum))
        peerUniStreams.raise(to: min(params.initialMaxStreamsUni, maximum))
        return takeStreamOpenWaiters()
    }

    /// Applies a MAX_STREAMS frame (RFC 9000 §19.11); a count above 2^60 is a frame encoding error.
    mutating func applyMaxStreams(
        bidirectional: Bool,
        maximum: UInt64
    ) throws(QUICProtocolError) -> [CheckedContinuation<Void, Never>] {
        guard maximum <= QUICPeerStreamCredit.maximumCount else {
            throw .malformedFrame("MAX_STREAMS above 2^60")
        }
        if bidirectional {
            peerBidiStreams.raise(to: maximum)
        }
        else {
            peerUniStreams.raise(to: maximum)
        }
        return takeStreamOpenWaiters()
    }

    /// Removes every waiting opener so the caller can resume them outside the lock.
    mutating func takeStreamOpenWaiters() -> [CheckedContinuation<Void, Never>] {
        let waiters = Array(streamOpenWaiters.values)
        streamOpenWaiters.removeAll()
        return waiters
    }
}
