internal import Crypto
internal import HTTPCore
internal import HTTPTLS
internal import HTTPTransport
internal import Synchronization

extension PortableQUICServerConnection {
    func receiveCrypto(_ cryptoChunks: [UInt8], space _: QUICPacketSpace) async throws {
        var tlsCopy = core.withLock(\.tls)
        let events = try await tlsCopy.receiveQUICCrypto(cryptoChunks)
        let flights = tlsCopy.drainQUICHandshakeFlights()
        // swiftlint:disable:next closure_body_length
        let outboundPackets: [[UInt8]] = try core.withLock { st in
            // Checked before any key or flight leaves, so a bad peer gets only a close.
            try st.adoptClientTransportParameters(tlsCopy.peerQUICTransportParameters)
            st.tls = tlsCopy
            if let hs = tlsCopy.quicHandshakeSecrets, st.handshakeSend == nil {
                st.handshakeReceive = QUICPacketProtection(
                    suite: hs.suite, trafficSecret: hs.client
                )
                st.handshakeSend = QUICPacketProtection(
                    suite: hs.suite, trafficSecret: hs.server
                )
            }
            if let app = tlsCopy.quicApplicationSecrets, st.applicationSend == nil {
                let cApp = QUICPacketProtection(suite: app.suite, trafficSecret: app.client)
                let sApp = QUICPacketProtection(suite: app.suite, trafficSecret: app.server)
                st.applicationReceive = cApp
                st.applicationReceiveNext = cApp.updatedKeyPhase()
                st.applicationSend = sApp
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
                    if let ack = st.ack(for: .initial) { f.append(ack) }
                    f.append(.crypto(offset: off, data: flight.bytes))
                    out.append(
                        try QUICPacketCodec.encodeInitial(
                            dcid: st.peerConnectionID,
                            scid: st.localConnectionID,
                            packetNumber: pn,
                            frames: f,
                            protector: st.initialSend,
                            minimumDatagramSize: 0
                        )
                    )
                }
                else if flight.level == 2, let hsSrv = st.handshakeSend {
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
                                dcid: st.peerConnectionID,
                                scid: st.localConnectionID,
                                packetNumber: pn,
                                frames: [.crypto(offset: off, data: slice)],
                                protector: hsSrv
                            )
                        )
                        idx = end
                    }
                }
            }
            if justCompleted, let app = st.applicationSend {
                // RFC 9001 §4.1.2: Server sends HANDSHAKE_DONE in 1-RTT packet once client Finished verifies
                let pn = st.nextPN[.application] ?? 0
                st.nextPN[.application] = pn + 1
                let f: [QUICFrame] = [.handshakeDone]
                if let hsSrv = st.handshakeSend, let ack = st.ack(for: .handshake) {
                    let hsPN = st.nextPN[.handshake] ?? 0
                    st.nextPN[.handshake] = hsPN + 1
                    out.append(
                        try QUICPacketCodec.encodeHandshake(
                            dcid: st.peerConnectionID,
                            scid: st.localConnectionID,
                            packetNumber: hsPN,
                            frames: [ack],
                            protector: hsSrv
                        )
                    )
                }
                out.append(
                    try QUICPacketCodec.encodeShortHeader(
                        dcid: st.peerConnectionID,
                        packetNumber: pn,
                        keyPhase: st.sendKeyPhase,
                        frames: f,
                        protector: app
                    )
                )
            }
            return out
        }
        for pkt in outboundPackets { try transmit(pkt) }
    }

    /// Sends a pending ACK and any pending MAX_* credit frames in one 1-RTT packet per batch.
    func flushControlFrames() throws {
        while let packet = try core.withLock({ try $0.sealControlPacket() }) {
            try transmit(packet)
        }
        scheduleDelayedAck()
    }
}

extension PortableQUICServerConnection: PortableQUICConnectionCore {
    static var role: QUICEndpointRole { .server }

    func announce(_ stream: PortableQUICStream) {
        inboundCont.yield(stream)
    }

    /// The server opens only its own control and QPACK streams, within the client's initial
    /// grant; later MAX_STREAMS raises are not needed for that.
    func streamsGranted(_: [(bidirectional: Bool, maximum: UInt64)]) {
        // Nothing waits on stream credit on the server side.
    }

    func transmit(_ datagram: [UInt8]) throws {
        let ready = core.withLock { $0.amplification.send(datagram) }
        for allowed in ready { try sendToSocket(allowed) }
    }

    /// Sends what the amplification limit held back and now allows; validation lifts the limit.
    func releaseHeldDatagrams(validatingAddress validates: Bool) throws {
        let ready = core.withLock { st in
            validates ? st.amplification.validate() : st.amplification.release()
        }
        for allowed in ready { try sendToSocket(allowed) }
    }
}

extension PortableQUICServerConnection.CoreState: PortableQUICSendState {}

extension PortableQUICServerConnection.CoreState {
    /// Validates the client's transport parameters once TLS delivers them and authenticates its
    /// connection ID (RFC 9000 §7.3, §7.4, §18.2).
    mutating func adoptClientTransportParameters(_ encoded: [UInt8]?) throws(QUICProtocolError) {
        guard peerTransportParameters == nil, let encoded else {
            return
        }
        let params = try QUICTransportParameters.decode(encoded, sentBy: .client)
        try params.authenticateClient(initialSourceConnectionID: peerConnectionID)
        peerTransportParameters = params
    }
}
