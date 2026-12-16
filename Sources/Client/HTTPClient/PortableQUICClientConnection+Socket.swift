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
#elseif canImport(Musl)
    internal import Musl
#endif

extension PortableQUICClientConnection {
    /// Feeds reassembled CRYPTO bytes into TLS (async: X.509 validation is async).
    func receiveCrypto(_ cryptoChunks: [UInt8], space _: QUICPacketSpace) async throws {
        var openers: [CheckedContinuation<Void, Never>] = []
        defer { for opener in openers { opener.resume() } }
        var tlsCopy = core.withLock(\.tls)
        let events = try await tlsCopy.receiveQUICCrypto(cryptoChunks)
        let flights = tlsCopy.drainQUICHandshakeFlights()
        let outboundPackets: [[UInt8]] = try core.withLock { st in
            st.tls = tlsCopy
            if tlsCopy.quicHandshakeSecrets != nil, st.handshakeSend == nil {
                // RFC 9001 §4.9.1: with Handshake keys the client stops sending Initial packets,
                // so nothing of that space is resent.
                st.transport.recovery.discardSpace(.initial)
            }
            st.installKeys(
                handshake: tlsCopy.quicHandshakeSecrets,
                application: tlsCopy.quicApplicationSecrets,
                role: .client
            )
            for ev in events {
                if case .handshakeCompleted(let params) = ev {
                    openers += try st.applyPeerTransportParameters(
                        tlsCopy.peerQUICTransportParameters
                    )
                    st.negotiatedALPN = params.alpnProtocol
                    st.handshakeComplete = true
                }
            }
            return st.sealCryptoFlights(
                flights,
                clientInitialPadding: QUICPacketCodec.minimumInitialDatagramSize
            )
        }
        for pkt in outboundPackets { try transmit(pkt) }
    }

    func flushControlFrames() throws {
        let packets: [[UInt8]] = try core.withLock { st in
            var out: [[UInt8]] = []
            if st.handshakeSend == nil, let ack = st.takeAck(for: .initial) {
                out += st.sealLongHeader(
                    [ack],
                    in: .initial,
                    minimumDatagramSize: QUICPacketCodec.minimumInitialDatagramSize
                )
            }
            if let ack = st.takeAck(for: .handshake) {
                out += st.sealLongHeader([ack], in: .handshake)
            }
            if let packet = try st.sealControlPacket() { out.append(packet) }
            return out
        }
        for pkt in packets { try transmit(pkt) }
        scheduleDelayedAck()
    }

    // MARK: - POSIX UDP Socket
}
