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
        var deliveries: [PortableQUICDelivery] = []
        var lostToResend: [QUICFrame] = []
        var closeErr: QUICProtocolError?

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

                    default:
                        st.applyPeerFrame(
                            frame,
                            makeStream: makeStream,
                            deliveries: &deliveries,
                            violation: &closeErr
                        )
                        if closeErr != nil { break frameLoop }
                }
            }
        }

        try await settle(deliveries, violation: closeErr) { inboundCont.yield($0) }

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

    /// Sends a pending ACK and any pending MAX_* credit frames in one 1-RTT packet per batch.
    func flushControlFrames() throws {
        while true {
            let pkt: [UInt8]? = try core.withLock { st in
                guard !st.closed, let app = st.appServer else {
                    return nil
                }
                let control = st.ledger.takeControlFrames()
                var frames = control
                if let ack = st.takeApplicationAck() { frames.append(ack) }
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

extension PortableQUICServerConnection: PortableQUICConnectionCore {
    func transmit(_ datagram: [UInt8]) throws {
        try sendDatagram(datagram)
    }
}

extension PortableQUICServerConnection.CoreState: PortableQUICSendState {
    var peerConnectionID: [UInt8] { clientSCID }
    var applicationSendProtection: QUICPacketProtection? { appServer }
    var sendKeyPhase: Bool { appServerKeyPhase }
}
