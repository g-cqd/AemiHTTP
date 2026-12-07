internal import Crypto
internal import HTTPCore
internal import HTTPTLS
internal import HTTPTLSRSA
internal import HTTPTransport
internal import Synchronization

final class PortableQUICServerConnection: QUICConnection, Sendable {
    let peer: TransportAddress
    let admissionTicket: AdmissionTicket?
    /// Puts a datagram on the socket; everything goes through ``transmit(_:)`` first (§8.1).
    let sendToSocket: @Sendable ([UInt8]) throws -> Void
    let onClose: (@Sendable () -> Void)?
    let inboundStream: AsyncStream<any QUICStream>
    let inboundCont: AsyncStream<any QUICStream>.Continuation

    struct CoreState {
        var tls: TLSServerConnection
        var serverSCID: [UInt8]
        var clientSCID: [UInt8]
        var initialClient: QUICPacketProtection
        var initialServer: QUICPacketProtection
        var handshakeClient: QUICPacketProtection?
        var handshakeServer: QUICPacketProtection?
        var appClient: QUICPacketProtection?
        var appServer: QUICPacketProtection?
        var appClientNext: QUICPacketProtection?
        var appServerKeyPhase = false
        var appClientKeyPhase = false
        var nextPN: [QUICPacketSpace: UInt64] = [.initial: 0, .handshake: 0, .application: 0]
        var largestRecvPN: [QUICPacketSpace: UInt64] = [:]
        var receivedPackets: [QUICPacketSpace: QUICReceivedPackets] = [:]
        /// The peer's transport parameters, once the handshake delivered them.
        var peerTransportParameters: QUICTransportParameters?
        var ackNeeded: [QUICPacketSpace: Bool] = [:]
        var cryptoReassemblers: [QUICPacketSpace: QUICByteReassembler] = [:]
        var cryptoSendOffset: [QUICPacketSpace: UInt64] = [.initial: 0, .handshake: 0]
        var nextServerBidi: UInt64 = 1
        var nextServerUni: UInt64 = 3
        var streamSendOffset: [QUICStreamID: UInt64] = [:]
        var streamBoxes: [QUICStreamID: PortableQUICStream] = [:]
        /// RFC 9000 §2–§4: what the peer may open and send, as advertised in ``localLimits``.
        var ledger = QUICStreamLedger(isServer: true, limits: localLimits)
        /// RFC 9000 §8.1: what may be sent before the client's address is validated.
        var amplification = QUICAmplificationLimit()
        /// RFC 9000 §10.1: when the connection may be discarded for inactivity.
        var idle: QUICIdleTimer
        /// RFC 9000 §13.2: when the 1-RTT ACK is due.
        var ackSchedule = QUICAckSchedule(
            maxAckDelay: .milliseconds(Int64(localLimits.maxAckDelayMs))
        )
        var recovery = QUICLossRecovery()
        var negotiatedALPN: String?
        var handshakeComplete = false
        var yielded = false
        var closed = false
    }

    let core: Mutex<CoreState>
    /// The task that discards the connection at its idle deadline.
    let idleTimer = Mutex<Task<Void, Never>?>(nil)
    /// Sends a delayed 1-RTT ACK at its deadline.
    let ackTimer = QUICAckTimer()

    /// The limits the server advertises in its transport parameters and then enforces.
    static let localLimits = QUICTransportParameters()

    var negotiatedApplicationProtocol: String? { core.withLock(\.negotiatedALPN) }
    var isReady: Bool { core.withLock(\.handshakeComplete) }

    func markYielded() -> Bool {
        core.withLock { st in
            guard !st.yielded else {
                return false
            }
            st.yielded = true
            return true
        }
    }

    init(
        peer: TransportAddress,
        clientOriginalDCID: [UInt8],
        clientSCID: [UInt8],
        identitySelector: any TLSIdentitySelector,
        alpnProtocols: [String],
        admissionTicket: AdmissionTicket? = nil,
        idleTimeout: Duration = .seconds(30),
        handshakeTimeout: Duration = .seconds(10),
        sendDatagram: @escaping @Sendable ([UInt8]) throws -> Void,
        onClose: (@Sendable () -> Void)? = nil
    ) {
        self.peer = peer
        self.admissionTicket = admissionTicket
        self.sendToSocket = sendDatagram
        self.onClose = onClose
        let (s, c) = AsyncStream<any QUICStream>.makeStream()
        self.inboundStream = s
        self.inboundCont = c

        let scid = Array(TLSSystemEntropy().serverRandom().prefix(8))
        var tlsConfig = TLSServerConfiguration()
        tlsConfig.alpnProtocols = alpnProtocols
        tlsConfig.certificateVerifier = TLSRSACertificateVerifier()
        var transportParameters = Self.localLimits
        transportParameters.originalDestinationConnectionID = clientOriginalDCID
        transportParameters.initialSourceConnectionID = scid
        transportParameters.maxIdleTimeoutMs = UInt64(idleTimeout / .milliseconds(1))
        tlsConfig.quicTransportParameters = transportParameters.encode()

        let tls = TLSServerConnection(configuration: tlsConfig, identitySelector: identitySelector)
        let (initClient, initServer) = QUICPacketProtection.initialProtectors(
            destinationConnectionID: clientOriginalDCID
        )
        self.core = Mutex(
            CoreState(
                tls: tls,
                serverSCID: scid,
                clientSCID: clientSCID,
                initialClient: initClient,
                initialServer: initServer,
                idle: QUICIdleTimer(
                    idleTimeout: idleTimeout,
                    handshakeTimeout: handshakeTimeout,
                    now: .now
                )
            )
        )
        startAckTimer()
    }

    func inboundStreams() -> AsyncStream<any QUICStream> { inboundStream }

    func openStream(direction: QUICStreamDirection) async -> any QUICStream {
        core.withLock { st in
            let rawID: UInt64
            if direction == .bidirectional {
                rawID = st.nextServerBidi
                st.nextServerBidi += 4
            }
            else {
                rawID = st.nextServerUni
                st.nextServerUni += 4
            }
            let sid = QUICStreamID(rawID)
            let box = makeStream(sid)
            st.streamBoxes[sid] = box
            st.ledger.openLocal(sid)
            return box
        }
    }

    func close(errorCode: UInt64) async {
        await close(with: .applicationClose(errorCode))
    }

    /// Closes the connection after `error`; a transport violation names its RFC 9000 §20.1 code.
    func close(after error: QUICProtocolError) async {
        await close(with: .closing(after: error))
    }

    /// Discards the connection without a word, as an idle timeout does (RFC 9000 §10.1).
    func discard() async {
        await close(with: nil)
    }

    /// Closes the connection, sending `closeFrame` when one is given and 1-RTT keys exist.
    private func close(with closeFrame: QUICFrame?) async {
        idleTimer.withLock { $0?.cancel() }
        ackTimer.cancel()
        let bye: [UInt8]? = core.withLock { st in
            guard !st.closed else {
                return nil
            }
            st.closed = true
            let boxes = st.streamBoxes.values
            st.streamBoxes.removeAll()
            for box in boxes { box.fail(TransportError.closed) }
            guard let closeFrame, let app = st.appServer else {
                return nil
            }
            return try? st.sealApplication([closeFrame], tracking: [], protector: app)
        }
        if let bye { try? transmit(bye) }
        inboundCont.finish()
        onClose?()
    }

    /// What one datagram did to the connection.
    struct DatagramOutcome {
        /// Whether at least one packet in it authenticated.
        let authenticated: Bool
        /// Whether it completed the handshake.
        let becameReady: Bool
    }

    /// Processes an inbound UDP datagram from this peer.
    // swiftlint:disable:next cyclomatic_complexity
    func handleDatagram(_ datagram: [UInt8]) async throws -> DatagramOutcome {
        // §8.1: every byte from the address counts, discarded datagrams included.
        core.withLock { $0.amplification.received(datagram.count) }
        let wasComplete = core.withLock(\.handshakeComplete)
        let snap = core.withLock { st in
            (
                st.serverSCID.count,
                st.initialClient,
                st.handshakeClient,
                st.appClient,
                st.appClientNext,
                st.appClientKeyPhase,
                st.largestRecvPN
            )
        }
        let decoded = try QUICPacketCodec.decodeDatagram(
            datagram,
            localCIDLength: snap.0,
            initialProtector: snap.1,
            handshakeProtector: snap.2,
            applicationProtector: snap.3,
            nextApplicationProtector: snap.4,
            currentKeyPhase: snap.5,
            largestReceived: snap.6
        )

        var installedNewKeys = false
        var pass2Packets: [QUICDecodedPacket] = []
        for pkt in decoded {
            switch pkt {
                case .initial(_, let scid, _, let pn, let frames):
                    let hadHS = core.withLock { $0.handshakeClient != nil }
                    let fresh = core.withLock { st in
                        if !scid.isEmpty { st.clientSCID = scid }
                        return st.recordReceived(pn, in: .initial, frames: frames)
                    }
                    if fresh { try await processFrames(frames, space: .initial) }
                    if !hadHS, core.withLock({ $0.handshakeClient != nil }) {
                        installedNewKeys = true
                    }

                case .handshake(_, _, let pn, let frames):
                    let hadApp = core.withLock { $0.appClient != nil }
                    try await processIfFresh(pn, in: .handshake, frames: frames)
                    if !hadApp, core.withLock({ $0.appClient != nil }) { installedNewKeys = true }

                case .shortHeader(let pn, let keyPhase, let frames):
                    core.withLock { st in
                        if keyPhase != st.appClientKeyPhase, let nextC = st.appClientNext {
                            st.appClient = nextC
                            st.appClientNext = nextC.updatedKeyPhase()
                            st.appClientKeyPhase = keyPhase
                            if let curS = st.appServer {
                                st.appServer = curS.updatedKeyPhase()
                                st.appServerKeyPhase.toggle()
                            }
                        }
                    }
                    try await processIfFresh(pn, in: .application, frames: frames)

                case .retry:
                    break
            }
        }

        if installedNewKeys {
            let snap2 = core.withLock { st in
                (
                    st.serverSCID.count, st.handshakeClient, st.appClient, st.appClientNext,
                    st.appClientKeyPhase, st.largestRecvPN
                )
            }
            pass2Packets = try QUICPacketCodec.decodeDatagram(
                datagram,
                localCIDLength: snap2.0,
                initialProtector: nil,
                handshakeProtector: snap2.1,
                applicationProtector: snap2.2,
                nextApplicationProtector: snap2.3,
                currentKeyPhase: snap2.4,
                largestReceived: snap2.5
            )
            for pkt in pass2Packets {
                if case .handshake(_, _, let pn, let frames) = pkt {
                    try await processIfFresh(pn, in: .handshake, frames: frames)
                }
                else if case .shortHeader(let pn, _, let frames) = pkt {
                    try await processIfFresh(pn, in: .application, frames: frames)
                }
            }
        }

        // §8.1: a Handshake packet from the client proves it owns the address.
        let validates = (decoded + pass2Packets)
            .contains { packet in
                if case .handshake = packet {
                    true
                }
                else {
                    false
                }
            }
        try releaseHeldDatagrams(validatingAddress: validates)
        core.withLock { st in st.noteActivity(authenticated: !decoded.isEmpty) }
        try flushControlFrames()
        return DatagramOutcome(
            authenticated: !decoded.isEmpty,
            becameReady: !wasComplete && core.withLock(\.handshakeComplete)
        )
    }

    deinit {
        // Cleanup is driven explicitly by close/shutdown.
    }
}
