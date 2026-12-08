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
            let sid = QUICStreamID(rawID)
            st.ledger.openLocal(sid)
            let box = makeStream(sid)
            st.streamBoxes[sid] = box
            return box
        }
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
            throw .transport(.transportParameter, "missing quic_transport_parameters")
        }
        let params = try QUICTransportParameters.decode(encoded, sentBy: .server)
        // RFC 9000 §7.3: by now the peer's ID is the Source ID of the server's Initial.
        try params.authenticateServer(
            originalDestinationConnectionID: originalDCID,
            initialSourceConnectionID: peerConnectionID,
            retrySourceConnectionID: acceptedRetrySourceConnectionID
        )
        peerTransportParameters = params
        recovery.adoptPeerMaxAckDelay(.milliseconds(Int64(params.maxAckDelayMs)))
        let maximum = QUICPeerStreamCredit.maximumCount
        peerBidiStreams.raise(to: min(params.initialMaxStreamsBidi, maximum))
        peerUniStreams.raise(to: min(params.initialMaxStreamsUni, maximum))
        return takeStreamOpenWaiters()
    }

    /// Applies a MAX_STREAMS frame (RFC 9000 §19.11); the decoder already refused counts above 2^60.
    mutating func applyMaxStreams(
        bidirectional: Bool,
        maximum: UInt64
    ) -> [CheckedContinuation<Void, Never>] {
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

extension PortableQUICClientConnection: PortableQUICConnectionCore {
    static var role: QUICEndpointRole { .client }

    func announce(_ stream: PortableQUICStream) {
        inboundUniCont.yield(stream)
    }

    func streamsGranted(_ grants: [(bidirectional: Bool, maximum: UInt64)]) {
        let openers = core.withLock { st in
            grants.flatMap {
                st.applyMaxStreams(bidirectional: $0.bidirectional, maximum: $0.maximum)
            }
        }
        for opener in openers { opener.resume() }
    }
}

extension PortableQUICClientConnection.CoreState: PortableQUICSendState {}
