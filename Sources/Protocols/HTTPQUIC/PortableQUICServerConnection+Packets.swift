internal import Crypto
internal import HTTPCore
internal import HTTPTLS
internal import HTTPTransport
internal import Synchronization

extension PortableQUICServerConnection {
    func recordRecvPN(
        _ pn: UInt64, space: QUICPacketSpace, frames: [QUICFrame], state: inout CoreState
    ) {
        if state.hasRecvPN[space] != true || pn > (state.largestRecvPN[space] ?? 0) {
            state.largestRecvPN[space] = pn
            state.hasRecvPN[space] = true
        }
        let ackEliciting = frames.contains {
            switch $0 {
                case .ack, .padding, .connectionClose:
                    false
                default:
                    true
            }
        }
        if ackEliciting { state.ackNeeded[space] = true }
    }

    // swiftlint:disable:next cyclomatic_complexity
    func processFrames(_ frames: [QUICFrame], space: QUICPacketSpace) async throws {
        var cryptoChunks: [UInt8] = []
        var newStreams: [PortableQUICStream] = []
        var deliveries: [(PortableQUICStream, [UInt8], Bool)] = []
        var resets: [(PortableQUICStream, UInt64)] = []
        var lostToResend: [QUICFrame] = []
        var closeErr: QUICProtocolError?

        // swiftlint:disable:next closure_body_length
        core.withLock { st in
            frameLoop: for frame in frames {
                switch frame {
                    case .ack(let largest, let delay, let firstRange, let extra):
                        let outcome = st.recovery.onAckReceived(
                            space: space,
                            largestAcked: largest,
                            ackDelayMs: delay,
                            firstRange: firstRange,
                            extraRanges: extra
                        )
                        lostToResend.append(contentsOf: outcome.lostFrames)

                    case .crypto(let offset, let data):
                        var reasm = st.cryptoReassemblers[space] ?? QUICByteReassembler()
                        let (ready, _) = reasm.insert(offset: offset, data: data)
                        st.cryptoReassemblers[space] = reasm
                        if !ready.isEmpty { cryptoChunks.append(contentsOf: ready) }

                    case .stream(let rawID, let offset, let fin, let data):
                        do throws(QUICProtocolError) {
                            let reception = try receiveStream(
                                id: QUICStreamID(rawID),
                                offset: offset,
                                fin: fin,
                                data: data,
                                state: &st
                            )
                            guard let reception else { continue frameLoop }
                            if reception.isNew { newStreams.append(reception.box) }
                            if !reception.ready.isEmpty || reception.reachedFin {
                                deliveries.append(
                                    (reception.box, reception.ready, reception.reachedFin)
                                )
                            }
                        }
                        catch {
                            closeErr = error
                            break frameLoop
                        }

                    case .connectionClose(_, let code, _, let reason):
                        closeErr = .connectionClosed(errorCode: code, reason: reason)

                    case .resetStream(let rawID, let code, let finalSize):
                        do throws(QUICProtocolError) {
                            let reset = try receiveReset(
                                id: QUICStreamID(rawID), finalSize: finalSize, state: &st
                            )
                            if let reset { resets.append((reset, code)) }
                        }
                        catch {
                            closeErr = error
                            break frameLoop
                        }

                    default:
                        break
                }
            }
        }

        if let closeErr {
            await close(after: closeErr)
            throw closeErr
        }

        for (box, code) in resets {
            box.fail(QUICProtocolError.connectionClosed(errorCode: code, reason: "stream reset"))
        }
        for box in newStreams { inboundCont.yield(box) }
        for (box, bytes, fin) in deliveries { box.deliver(bytes, fin: fin) }

        if !lostToResend.isEmpty, space == .application {
            try retransmitApplicationFrames(lostToResend)
        }

        if !cryptoChunks.isEmpty {
            var tlsCopy = core.withLock(\.tls)
            let events = try await tlsCopy.receiveQUICCrypto(cryptoChunks)
            let flights = tlsCopy.drainQUICHandshakeFlights()
            // swiftlint:disable:next closure_body_length
            let outboundPackets: [[UInt8]] = try core.withLock { st in
                st.tls = tlsCopy
                if let hs = tlsCopy.quicHandshakeSecrets, st.handshakeServer == nil {
                    st.handshakeClient = QUICPacketProtection(
                        suite: hs.suite, trafficSecret: hs.client
                    )
                    st.handshakeServer = QUICPacketProtection(
                        suite: hs.suite, trafficSecret: hs.server
                    )
                }
                if let app = tlsCopy.quicApplicationSecrets, st.appServer == nil {
                    let cApp = QUICPacketProtection(suite: app.suite, trafficSecret: app.client)
                    let sApp = QUICPacketProtection(suite: app.suite, trafficSecret: app.server)
                    st.appClient = cApp
                    st.appClientNext = cApp.updatedKeyPhase()
                    st.appServer = sApp
                }
                var justCompleted = false
                for ev in events {
                    if case .handshakeCompleted(let params) = ev {
                        st.negotiatedALPN = params.alpnProtocol
                        st.handshakeComplete = true
                        justCompleted = true
                    }
                }
                var out: [[UInt8]] = []
                for flight in flights {
                    if flight.level == 0 {
                        let pn = st.nextPN[.initial] ?? 0
                        st.nextPN[.initial] = pn + 1
                        let off = st.cryptoSendOffset[.initial] ?? 0
                        st.cryptoSendOffset[.initial] = off + UInt64(flight.bytes.count)
                        var f: [QUICFrame] = []
                        if let largest = st.largestRecvPN[.initial] {
                            f.append(
                                .ack(
                                    largest: largest, delay: 0, firstRange: largest, extraRanges: []
                                )
                            )
                            st.ackNeeded[.initial] = false
                        }
                        f.append(.crypto(offset: off, data: flight.bytes))
                        out.append(
                            try QUICPacketCodec.encodeInitial(
                                dcid: st.clientSCID,
                                scid: st.serverSCID,
                                packetNumber: pn,
                                frames: f,
                                protector: st.initialServer,
                                minimumDatagramSize: 0
                            )
                        )
                    }
                    else if flight.level == 2, let hsSrv = st.handshakeServer {
                        // Chunk Handshake CRYPTO flight into <= 1150-byte UDP packets so certs fit under MTU!
                        var idx = 0
                        while idx < flight.bytes.count {
                            let end = min(idx + 1_150, flight.bytes.count)
                            let slice = Array(flight.bytes[idx ..< end])
                            let pn = st.nextPN[.handshake] ?? 0
                            st.nextPN[.handshake] = pn + 1
                            let off = st.cryptoSendOffset[.handshake] ?? 0
                            st.cryptoSendOffset[.handshake] = off + UInt64(slice.count)
                            out.append(
                                try QUICPacketCodec.encodeHandshake(
                                    dcid: st.clientSCID,
                                    scid: st.serverSCID,
                                    packetNumber: pn,
                                    frames: [.crypto(offset: off, data: slice)],
                                    protector: hsSrv
                                )
                            )
                            idx = end
                        }
                    }
                }
                if justCompleted, let app = st.appServer {
                    // RFC 9001 §4.1.2: Server sends HANDSHAKE_DONE in 1-RTT packet once client Finished verifies
                    let pn = st.nextPN[.application] ?? 0
                    st.nextPN[.application] = pn + 1
                    let f: [QUICFrame] = [.handshakeDone]
                    if let largest = st.largestRecvPN[.handshake], let hsSrv = st.handshakeServer {
                        let hsPN = st.nextPN[.handshake] ?? 0
                        st.nextPN[.handshake] = hsPN + 1
                        st.ackNeeded[.handshake] = false
                        out.append(
                            try QUICPacketCodec.encodeHandshake(
                                dcid: st.clientSCID,
                                scid: st.serverSCID,
                                packetNumber: hsPN,
                                frames: [
                                    .ack(
                                        largest: largest,
                                        delay: 0,
                                        firstRange: largest,
                                        extraRanges: []
                                    )
                                ],
                                protector: hsSrv
                            )
                        )
                    }
                    out.append(
                        try QUICPacketCodec.encodeShortHeader(
                            dcid: st.clientSCID,
                            packetNumber: pn,
                            keyPhase: st.appServerKeyPhase,
                            frames: f,
                            protector: app
                        )
                    )
                }
                return out
            }
            for pkt in outboundPackets { try sendDatagram(pkt) }
        }
    }

    func sendStreamData(streamID: QUICStreamID, bytes: [UInt8], fin: Bool) throws {
        let maxChunk = 1_150
        var idx = 0
        repeat {
            let end = min(idx + maxChunk, bytes.count)
            let chunk = idx < end ? Array(bytes[idx ..< end]) : []
            let isLast = end == bytes.count
            let pkt: [UInt8] = try core.withLock { st in
                guard !st.closed, let app = st.appServer else { throw TransportError.closed }
                let off = st.streamSendOffset[streamID] ?? 0
                st.streamSendOffset[streamID] = off + UInt64(chunk.count)
                var frames: [QUICFrame] = [
                    .stream(id: streamID.rawValue, offset: off, fin: fin && isLast, data: chunk)
                ]
                if fin, isLast {
                    st.streamSendDone.insert(streamID)
                    st.releaseStreamIfFinished(streamID)
                }
                if isLast { frames += st.takeControlFrames() }
                if st.ackNeeded[.application] == true, let largest = st.largestRecvPN[.application]
                {
                    frames.append(.ack(largest: largest, delay: 0, firstRange: 0, extraRanges: []))
                    st.ackNeeded[.application] = false
                }
                return try st.sealApplication(frames, tracking: frames, protector: app)
            }
            try sendDatagram(pkt)
            idx = end
        } while idx < bytes.count
    }

    func retransmitApplicationFrames(_ frames: [QUICFrame]) throws {
        for frame in frames {
            let pkt: [UInt8]? = try core.withLock { st in
                guard !st.closed, let app = st.appServer else {
                    return nil
                }
                return try st.sealApplication([frame], tracking: [frame], protector: app)
            }
            if let pkt { try sendDatagram(pkt) }
        }
    }

    func sendResetStream(streamID: QUICStreamID, errorCode: UInt64) {
        let pkt: [UInt8]? = core.withLock { st in
            guard !st.closed, let app = st.appServer else {
                return nil
            }
            let finalSize = st.streamSendOffset[streamID] ?? 0
            st.streamSendDone.insert(streamID)
            st.releaseStreamIfFinished(streamID)
            let reset = QUICFrame.resetStream(
                streamID: streamID.rawValue,
                errorCode: errorCode,
                finalSize: finalSize
            )
            // RESET_STREAM must be delivered reliably (RFC 9000 §13.3), so loss recovery tracks it.
            return try? st.sealApplication([reset], tracking: [reset], protector: app)
        }
        if let pkt { try? sendDatagram(pkt) }
    }

    /// Sends a pending ACK and any pending MAX_* credit frames in one 1-RTT packet per batch.
    func flushAcks() throws {
        while true {
            let pkt: [UInt8]? = try core.withLock { st in
                guard !st.closed, let app = st.appServer else {
                    return nil
                }
                let control = st.takeControlFrames()
                var frames = control
                if st.ackNeeded[.application] == true, let largest = st.largestRecvPN[.application]
                {
                    st.ackNeeded[.application] = false
                    frames.append(.ack(largest: largest, delay: 0, firstRange: 0, extraRanges: []))
                }
                guard !frames.isEmpty else {
                    return nil
                }
                // Credit frames are ack-eliciting and retransmitted if lost (RFC 9000 §13.3).
                return try st.sealApplication(frames, tracking: control, protector: app)
            }
            guard let pkt else {
                return
            }
            try sendDatagram(pkt)
        }
    }
}

extension PortableQUICServerConnection.CoreState {
    /// Seals `frames` into the next 1-RTT packet; loss recovery tracks it when `tracking` is not empty.
    mutating func sealApplication(
        _ frames: [QUICFrame],
        tracking retransmittable: [QUICFrame],
        protector: QUICPacketProtection
    ) throws(QUICProtocolError) -> [UInt8] {
        let pn = nextPN[.application] ?? 0
        nextPN[.application] = pn + 1
        let encoded = try QUICPacketCodec.encodeShortHeader(
            dcid: clientSCID,
            packetNumber: pn,
            keyPhase: appServerKeyPhase,
            frames: frames,
            protector: protector
        )
        if !retransmittable.isEmpty {
            recovery.onPacketSent(
                space: .application,
                packetNumber: pn,
                bytes: encoded.count,
                ackEliciting: true,
                frames: retransmittable
            )
        }
        return encoded
    }

    /// Takes up to 64 pending credit frames, few enough to share a packet with data or an ACK.
    mutating func takeControlFrames() -> [QUICFrame] {
        let batch = Array(pendingControlFrames.prefix(64))
        pendingControlFrames.removeFirst(batch.count)
        return batch
    }
}
