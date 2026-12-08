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
        let outboundPackets: [[UInt8]] = try core.withLock { st in
            // Checked before any key or flight leaves, so a bad peer gets only a close.
            try st.adoptClientTransportParameters(tlsCopy.peerQUICTransportParameters)
            st.tls = tlsCopy
            st.installKeys(
                handshake: tlsCopy.quicHandshakeSecrets,
                application: tlsCopy.quicApplicationSecrets,
                role: .server
            )
            var justCompleted = false
            for ev in events {
                if case .handshakeCompleted(let params) = ev {
                    st.negotiatedALPN = params.alpnProtocol
                    st.handshakeComplete = true
                    // RFC 9001 §4.1.2: a server's handshake is confirmed when it completes.
                    st.transport.handshakeConfirmed = true
                    justCompleted = true
                }
            }
            var out = st.sealCryptoFlights(flights, clientInitialPadding: 0)
            if justCompleted, let app = st.applicationSend {
                // RFC 9001 §4.1.2: the server sends HANDSHAKE_DONE once the client's Finished
                // verifies; it is resent if lost (RFC 9000 §13.3).
                if let ack = st.ack(for: .handshake) {
                    out += st.sealLongHeader([ack], in: .handshake)
                }
                let done: [QUICFrame] = [.handshakeDone]
                out.append(try st.sealApplication(done, tracking: done, protector: app))
                // RFC 9001 §4.9: the server's handshake is confirmed; Initial and Handshake
                // packets are no longer sent, so nothing of those spaces is resent.
                st.transport.recovery.discardSpace(.initial)
                st.transport.recovery.discardSpace(.handshake)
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
        guard transport.peerTransportParameters == nil, let encoded else {
            return
        }
        let params = try QUICTransportParameters.decode(encoded, sentBy: .client)
        try params.authenticateClient(initialSourceConnectionID: peerConnectionID)
        adoptPeerLimits(params)
    }
}
