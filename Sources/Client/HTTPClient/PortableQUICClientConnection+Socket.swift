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
    /// Feeds reassembled CRYPTO bytes into TLS (async: X.509 validation is async).
    func receiveCrypto(_ cryptoChunks: [UInt8], space _: QUICPacketSpace) async throws {
        var openers: [CheckedContinuation<Void, Never>] = []
        defer { for opener in openers { opener.resume() } }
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
                            token: st.initialToken,
                            packetNumber: pn,
                            frames: [.crypto(offset: off, data: flight.bytes)],
                            protector: st.initialSend,
                            minimumDatagramSize: QUICPacketCodec.minimumInitialDatagramSize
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
                        token: st.initialToken,
                        packetNumber: pn,
                        frames: [ack],
                        protector: st.initialSend,
                        minimumDatagramSize: QUICPacketCodec.minimumInitialDatagramSize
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
