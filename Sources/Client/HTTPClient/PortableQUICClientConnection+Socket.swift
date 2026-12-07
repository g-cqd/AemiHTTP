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
        var openers: [CheckedContinuation<Void, Never>] = []
        defer { for opener in openers { opener.resume() } }
        var cryptoChunks: [UInt8] = []
        var streamDeliveries: [PortableQUICDelivery] = []
        var pathResponses: [[UInt8]] = []
        var closeError: QUICProtocolError?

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
                                        try? transmit(p)
                                    }
                                }
                            }
                        }

                    case .crypto(let offset, let data):
                        var reasm = st.cryptoReassemblers[space] ?? QUICByteReassembler()
                        let (ready, _) = reasm.insert(offset: offset, data: data)
                        st.cryptoReassemblers[space] = reasm
                        if !ready.isEmpty { cryptoChunks.append(contentsOf: ready) }

                    case .pathChallenge(let bytes):
                        pathResponses.append(bytes)

                    case .maxStreams(let bidirectional, let maximum):
                        do throws(QUICProtocolError) {
                            openers += try st.applyMaxStreams(
                                bidirectional: bidirectional, maximum: maximum
                            )
                        }
                        catch {
                            closeError = error
                            break frameLoop
                        }

                    default:
                        st.applyPeerFrame(
                            frame,
                            makeStream: makeStream,
                            deliveries: &streamDeliveries,
                            violation: &closeError
                        )
                        if closeError != nil { break frameLoop }
                }
            }
        }

        try await settle(streamDeliveries, violation: closeError) { inboundUniCont.yield($0) }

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
            for p in pkts { try? transmit(p) }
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
                        openers += try st.applyPeerTransportParameters(
                            tlsCopy.peerQUICTransportParameters
                        )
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
            for pkt in outboundPackets { try transmit(pkt) }
        }
    }

    func flushControlFrames() throws {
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
                let control = st.ledger.takeControlFrames()
                appFrames += control
                if !appFrames.isEmpty {
                    // Credit frames are retransmitted if lost (RFC 9000 §13.3).
                    out.append(try st.sealApplication(appFrames, tracking: control, protector: app))
                }
            }
            return out
        }
        for pkt in packets { try transmit(pkt) }
    }

    // MARK: - POSIX UDP Socket
}
