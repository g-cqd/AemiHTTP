internal import AemiRuntime
internal import Crypto
internal import Dispatch
internal import HTTPCore
internal import HTTPQUIC
internal import HTTPTLS
internal import HTTPTLSRSA
internal import HTTPTransport
internal import Synchronization

#if canImport(Darwin)
    internal import Darwin
#elseif canImport(Glibc)
    internal import Glibc
#endif

extension PortableQUICClientConnection {
    func recordRecvPN(
        _ pn: UInt64, space: QUICPacketSpace, frames: [QUICFrame], state: inout CoreState
    ) {
        if state.hasRecvPN[space] != true || pn > (state.largestRecvPN[space] ?? 0) {
            state.largestRecvPN[space] = pn
            state.hasRecvPN[space] = true
        }
        let isAckEliciting = frames.contains { frame in
            switch frame {
                case .ack, .padding, .connectionClose:
                    false
                default:
                    true
            }
        }
        if isAckEliciting {
            state.ackNeeded[space] = true
        }
    }

    // swiftlint:disable:next cyclomatic_complexity
    func processFrames(_ frames: [QUICFrame], space: QUICPacketSpace) async throws {
        var cryptoChunks: [UInt8] = []
        var newUniBoxes: [PortableQUICStream] = []
        var streamDeliveries: [(PortableQUICStream, [UInt8], Bool)] = []
        var pathResponses: [[UInt8]] = []
        var closeError: QUICProtocolError?

        // swiftlint:disable:next closure_body_length
        core.withLock { st in
            for frame in frames {
                switch frame {
                    case .ack(let largest, let delay, let firstRange, let extra):
                        let outcome = st.recovery.onAckReceived(
                            space: space,
                            largestAcked: largest,
                            ackDelayMs: delay,
                            firstRange: firstRange,
                            extraRanges: extra
                        )
                        if !outcome.lostFrames.isEmpty, space == .application {
                            for lost in outcome.lostFrames {
                                if let app = st.appClient {
                                    let pn = st.nextPN[.application] ?? 0
                                    st.nextPN[.application] = pn + 1
                                    if let p = try? QUICPacketCodec.encodeShortHeader(
                                        dcid: st.dcid,
                                        packetNumber: pn,
                                        keyPhase: st.appClientKeyPhase,
                                        frames: [lost],
                                        protector: app
                                    ) {
                                        st.recovery.onPacketSent(
                                            space: .application,
                                            packetNumber: pn,
                                            bytes: p.count,
                                            ackEliciting: true,
                                            frames: [lost]
                                        )
                                        try? sendUDP(p)
                                    }
                                }
                            }
                        }

                    case .crypto(let offset, let data):
                        var reasm = st.cryptoReassemblers[space] ?? QUICByteReassembler()
                        let (ready, _) = reasm.insert(offset: offset, data: data)
                        st.cryptoReassemblers[space] = reasm
                        if !ready.isEmpty { cryptoChunks.append(contentsOf: ready) }

                    case .stream(let rawID, let offset, let fin, let data):
                        let sid = QUICStreamID(rawID)
                        let box: PortableQUICStream
                        if let existing = st.streamBoxes[sid] {
                            box = existing
                        }
                        else {
                            let dir: QUICStreamDirection =
                                sid.isBidirectional ? .bidirectional : .unidirectional
                            box = PortableQUICStream(
                                id: sid,
                                direction: dir,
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
                            newUniBoxes.append(box)
                        }
                        var reasm = st.streamReassemblers[sid] ?? QUICByteReassembler()
                        let (ready, reachedFin) = reasm.insert(offset: offset, data: data, fin: fin)
                        st.streamReassemblers[sid] = reasm
                        if !ready.isEmpty || reachedFin {
                            streamDeliveries.append((box, ready, reachedFin))
                        }
                        st.recvDataCount += UInt64(data.count)
                        st.streamRecvCount[sid, default: 0] += UInt64(data.count)

                    case .pathChallenge(let bytes):
                        pathResponses.append(bytes)

                    case .connectionClose(_, let code, _, let reason):
                        closeError = .connectionClosed(errorCode: code, reason: reason)

                    case .resetStream(let rawID, let code, _):
                        let sid = QUICStreamID(rawID)
                        if let box = st.streamBoxes.removeValue(forKey: sid) {
                            box.fail(
                                QUICProtocolError.connectionClosed(
                                    errorCode: code, reason: "stream reset"
                                )
                            )
                        }

                    default:
                        break
                }
            }
        }

        if let closeError {
            await close(errorCode: 0)
            throw closeError
        }

        for box in newUniBoxes { inboundUniCont.yield(box) }
        for (box, bytes, fin) in streamDeliveries { box.deliver(bytes, fin: fin) }

        if !pathResponses.isEmpty {
            let pkts: [[UInt8]] = core.withLock { st in
                guard let app = st.appClient else {
                    return []
                }
                return pathResponses.compactMap { data in
                    let pn = st.nextPN[.application] ?? 0
                    st.nextPN[.application] = pn + 1
                    return try? QUICPacketCodec.encodeShortHeader(
                        dcid: st.dcid,
                        packetNumber: pn,
                        frames: [.pathResponse(data)],
                        protector: app
                    )
                }
            }
            for p in pkts { try? sendUDP(p) }
        }

        // Feed reassembled CRYPTO bytes into HTTPTLS (async because X.509 validation is async)
        if !cryptoChunks.isEmpty {
            var tlsCopy = core.withLock(\.tls)
            let events = try await tlsCopy.receiveQUICCrypto(cryptoChunks)
            let flights = tlsCopy.drainQUICHandshakeFlights()
            // swiftlint:disable:next closure_body_length
            let outboundPackets: [[UInt8]] = try core.withLock { st in
                st.tls = tlsCopy
                if let hs = tlsCopy.quicHandshakeSecrets, st.handshakeClient == nil {
                    st.handshakeClient = QUICPacketProtection(
                        suite: hs.suite, trafficSecret: hs.client
                    )
                    st.handshakeServer = QUICPacketProtection(
                        suite: hs.suite, trafficSecret: hs.server
                    )
                }
                if let app = tlsCopy.quicApplicationSecrets, st.appClient == nil {
                    st.appClient = QUICPacketProtection(suite: app.suite, trafficSecret: app.client)
                    let sApp = QUICPacketProtection(suite: app.suite, trafficSecret: app.server)
                    st.appServer = sApp
                    st.appServerNext = sApp.updatedKeyPhase()
                }
                for ev in events {
                    if case .handshakeCompleted(let params) = ev {
                        st.negotiatedALPN = params.alpnProtocol
                        st.handshakeComplete = true
                    }
                }
                var out: [[UInt8]] = []
                for flight in flights {
                    if flight.level == 0 {
                        let pn = st.nextPN[.initial] ?? 0
                        st.nextPN[.initial] = pn + 1
                        let off = st.cryptoSendOffset[.initial] ?? 0
                        st.cryptoSendOffset[.initial] = off + UInt64(flight.bytes.count)
                        out.append(
                            try QUICPacketCodec.encodeInitial(
                                dcid: st.dcid,
                                scid: st.scid,
                                token: st.retryToken,
                                packetNumber: pn,
                                frames: [.crypto(offset: off, data: flight.bytes)],
                                protector: st.initialClient,
                                minimumDatagramSize: 1_200
                            )
                        )
                    }
                    else if flight.level == 2, let hsClient = st.handshakeClient {
                        let pn = st.nextPN[.handshake] ?? 0
                        st.nextPN[.handshake] = pn + 1
                        let off = st.cryptoSendOffset[.handshake] ?? 0
                        st.cryptoSendOffset[.handshake] = off + UInt64(flight.bytes.count)
                        var hFrames: [QUICFrame] = []
                        if let largest = st.largestRecvPN[.handshake] {
                            hFrames.append(
                                .ack(
                                    largest: largest, delay: 0, firstRange: largest, extraRanges: []
                                )
                            )
                            st.ackNeeded[.handshake] = false
                        }
                        hFrames.append(.crypto(offset: off, data: flight.bytes))
                        out.append(
                            try QUICPacketCodec.encodeHandshake(
                                dcid: st.dcid,
                                scid: st.scid,
                                packetNumber: pn,
                                frames: hFrames,
                                protector: hsClient
                            )
                        )
                    }
                }
                return out
            }
            for pkt in outboundPackets { try sendUDP(pkt) }
        }
    }

    func flushPendingControlPackets() throws {
        // swiftlint:disable:next closure_body_length
        let packets: [[UInt8]] = try core.withLock { st in
            var out: [[UInt8]] = []
            if st.ackNeeded[.initial] == true, st.handshakeClient == nil,
                let largest = st.largestRecvPN[.initial]
            {
                let pn = st.nextPN[.initial] ?? 0
                st.nextPN[.initial] = pn + 1
                st.ackNeeded[.initial] = false
                out.append(
                    try QUICPacketCodec.encodeInitial(
                        dcid: st.dcid,
                        scid: st.scid,
                        token: st.retryToken,
                        packetNumber: pn,
                        frames: [
                            .ack(largest: largest, delay: 0, firstRange: largest, extraRanges: [])
                        ],
                        protector: st.initialClient,
                        minimumDatagramSize: 1_200
                    )
                )
            }
            if st.ackNeeded[.handshake] == true, let hs = st.handshakeClient,
                let largest = st.largestRecvPN[.handshake]
            {
                let pn = st.nextPN[.handshake] ?? 0
                st.nextPN[.handshake] = pn + 1
                st.ackNeeded[.handshake] = false
                out.append(
                    try QUICPacketCodec.encodeHandshake(
                        dcid: st.dcid,
                        scid: st.scid,
                        packetNumber: pn,
                        frames: [
                            .ack(largest: largest, delay: 0, firstRange: largest, extraRanges: [])
                        ],
                        protector: hs
                    )
                )
            }
            if let app = st.appClient {
                var appFrames: [QUICFrame] = []
                if st.ackNeeded[.application] == true, let largest = st.largestRecvPN[.application]
                {
                    appFrames.append(
                        .ack(largest: largest, delay: 0, firstRange: 0, extraRanges: [])
                    )
                    st.ackNeeded[.application] = false
                }
                if st.recvDataCount + 2 * 1_024 * 1_024 >= st.localMaxData {
                    st.localMaxData = st.recvDataCount + 4 * 1_024 * 1_024
                    appFrames.append(.maxData(st.localMaxData))
                }
                for (sid, received) in st.streamRecvCount {
                    let curMax = st.streamLocalMaxData[sid] ?? (1 * 1_024 * 1_024)
                    if received + 512 * 1_024 >= curMax {
                        let nextMax = received + 1 * 1_024 * 1_024
                        st.streamLocalMaxData[sid] = nextMax
                        appFrames.append(.maxStreamData(streamID: sid.rawValue, maximum: nextMax))
                    }
                }
                if !appFrames.isEmpty {
                    let pn = st.nextPN[.application] ?? 0
                    st.nextPN[.application] = pn + 1
                    out.append(
                        try QUICPacketCodec.encodeShortHeader(
                            dcid: st.dcid,
                            packetNumber: pn,
                            frames: appFrames,
                            protector: app
                        )
                    )
                }
            }
            return out
        }
        for pkt in packets { try sendUDP(pkt) }
    }

    // MARK: - POSIX UDP Socket
}
