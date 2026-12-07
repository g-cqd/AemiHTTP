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
    // swiftlint:disable:next cyclomatic_complexity
    func processFrames(_ frames: [QUICFrame], space: QUICPacketSpace) async throws {
        try await requirePermittedFrames(frames, in: space)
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
                    case .ack:
                        let lostFrames: [QUICFrame]
                        do throws(QUICProtocolError) {
                            lostFrames = try st.applyAck(frame, in: space)
                        }
                        catch {
                            closeError = error
                            break frameLoop
                        }
                        if !lostFrames.isEmpty, space == .application {
                            for lost in lostFrames {
                                if let app = st.applicationSend {
                                    let pn = st.nextPN[.application] ?? 0
                                    st.nextPN[.application] = pn + 1
                                    if let p = try? QUICPacketCodec.encodeShortHeader(
                                        dcid: st.peerConnectionID,
                                        packetNumber: pn,
                                        keyPhase: st.sendKeyPhase,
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
                        let ready: [UInt8]
                        do throws(QUICProtocolError) {
                            ready = try st.acceptCrypto(offset: offset, data: data, in: space)
                        }
                        catch {
                            closeError = error
                            break frameLoop
                        }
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
                guard let app = st.applicationSend else {
                    return []
                }
                return pathResponses.compactMap { data in
                    let pn = st.nextPN[.application] ?? 0
                    st.nextPN[.application] = pn + 1
                    return try? QUICPacketCodec.encodeShortHeader(
                        dcid: st.peerConnectionID,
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
                if let hs = tlsCopy.quicHandshakeSecrets, st.handshakeSend == nil {
                    st.handshakeSend = QUICPacketProtection(
                        suite: hs.suite,
                        trafficSecret: hs.client
                    )
                    st.handshakeReceive = QUICPacketProtection(
                        suite: hs.suite,
                        trafficSecret: hs.server
                    )
                }
                if let app = tlsCopy.quicApplicationSecrets, st.applicationSend == nil {
                    st.applicationSend = QUICPacketProtection(
                        suite: app.suite,
                        trafficSecret: app.client
                    )
                    let sApp = QUICPacketProtection(suite: app.suite, trafficSecret: app.server)
                    st.applicationReceive = sApp
                    st.applicationReceiveNext = sApp.updatedKeyPhase()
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
                                dcid: st.peerConnectionID,
                                scid: st.localConnectionID,
                                token: st.retryToken,
                                packetNumber: pn,
                                frames: [.crypto(offset: off, data: flight.bytes)],
                                protector: st.initialSend,
                                minimumDatagramSize: 1_200
                            )
                        )
                    }
                    else if flight.level == 2, let hsClient = st.handshakeSend {
                        let pn = st.nextPN[.handshake] ?? 0
                        st.nextPN[.handshake] = pn + 1
                        let off = st.cryptoSendOffset[.handshake] ?? 0
                        st.cryptoSendOffset[.handshake] = off + UInt64(flight.bytes.count)
                        var hFrames: [QUICFrame] = []
                        if let ack = st.ack(for: .handshake) { hFrames.append(ack) }
                        hFrames.append(.crypto(offset: off, data: flight.bytes))
                        out.append(
                            try QUICPacketCodec.encodeHandshake(
                                dcid: st.peerConnectionID,
                                scid: st.localConnectionID,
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
        let packets: [[UInt8]] = try core.withLock { st in
            var out: [[UInt8]] = []
            if st.handshakeSend == nil, let ack = st.takeAck(for: .initial) {
                let pn = st.nextPN[.initial] ?? 0
                st.nextPN[.initial] = pn + 1
                out.append(
                    try QUICPacketCodec.encodeInitial(
                        dcid: st.peerConnectionID,
                        scid: st.localConnectionID,
                        token: st.retryToken,
                        packetNumber: pn,
                        frames: [ack],
                        protector: st.initialSend,
                        minimumDatagramSize: 1_200
                    )
                )
            }
            if let hs = st.handshakeSend, let ack = st.takeAck(for: .handshake) {
                let pn = st.nextPN[.handshake] ?? 0
                st.nextPN[.handshake] = pn + 1
                out.append(
                    try QUICPacketCodec.encodeHandshake(
                        dcid: st.peerConnectionID,
                        scid: st.localConnectionID,
                        packetNumber: pn,
                        frames: [ack],
                        protector: hs
                    )
                )
            }
            if let packet = try st.sealControlPacket() { out.append(packet) }
            return out
        }
        for pkt in packets { try transmit(pkt) }
        scheduleDelayedAck()
    }

    // MARK: - POSIX UDP Socket
}
