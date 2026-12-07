internal import Crypto
internal import HTTPCore
internal import HTTPTLS
internal import HTTPTLSRSA
internal import HTTPTransport
internal import Synchronization

final class PortableQUICServerConnection: QUICConnection, Sendable {
    let peer: TransportAddress
    let admissionTicket: AdmissionTicket?
    let sendDatagram: @Sendable ([UInt8]) throws -> Void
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
        var hasRecvPN: [QUICPacketSpace: Bool] = [:]
        var ackNeeded: [QUICPacketSpace: Bool] = [:]
        var cryptoReassemblers: [QUICPacketSpace: QUICByteReassembler] = [:]
        var cryptoSendOffset: [QUICPacketSpace: UInt64] = [.initial: 0, .handshake: 0]
        var nextServerBidi: UInt64 = 1
        var nextServerUni: UInt64 = 3
        var streamSendOffset: [QUICStreamID: UInt64] = [:]
        var streamReassemblers: [QUICStreamID: QUICByteReassembler] = [:]
        var streamBoxes: [QUICStreamID: PortableQUICStream] = [:]
        /// RFC 9000 §4: what the peer may send and open, as advertised in ``localLimits``.
        var connectionReceive = QUICReceiveCredit(window: localLimits.initialMaxData)
        var streamReceive: [QUICStreamID: QUICReceiveCredit] = [:]
        var peerBidiStreams = QUICPeerStreamCredit(window: localLimits.initialMaxStreamsBidi)
        var peerUniStreams = QUICPeerStreamCredit(window: localLimits.initialMaxStreamsUni)
        var implicitlyOpened: Set<QUICStreamID> = []
        var streamRecvDone: Set<QUICStreamID> = []
        var streamSendDone: Set<QUICStreamID> = []
        /// MAX_DATA, MAX_STREAM_DATA and MAX_STREAMS frames waiting for the next 1-RTT packet.
        var pendingControlFrames: [QUICFrame] = []
        var recovery = QUICLossRecovery()
        var negotiatedALPN: String?
        var handshakeComplete = false
        var yielded = false
        var closed = false
    }

    let core: Mutex<CoreState>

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
        sendDatagram: @escaping @Sendable ([UInt8]) throws -> Void,
        onClose: (@Sendable () -> Void)? = nil
    ) {
        self.peer = peer
        self.admissionTicket = admissionTicket
        self.sendDatagram = sendDatagram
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
                initialServer: initServer
            )
        )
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
            let box = makeStreamBox(sid)
            st.streamBoxes[sid] = box
            st.streamReceive[sid] = QUICReceiveCredit(window: Self.receiveWindow(for: sid))
            return box
        }
    }

    func close(errorCode: UInt64) async {
        await close(
            with: .connectionClose(
                isApplication: true, errorCode: errorCode, frameType: nil, reason: ""
            )
        )
    }

    /// Closes the connection after `error`; a transport violation names its RFC 9000 §20.1 code.
    func close(after error: QUICProtocolError) async {
        guard case .transport(let code, let reason) = error else {
            await close(errorCode: 0)
            return
        }
        await close(
            with: .connectionClose(
                isApplication: false, errorCode: code.rawValue, frameType: 0, reason: reason
            )
        )
    }

    private func close(with closeFrame: QUICFrame) async {
        let bye: [UInt8]? = core.withLock { st in
            guard !st.closed else {
                return nil
            }
            st.closed = true
            let boxes = st.streamBoxes.values
            st.streamBoxes.removeAll()
            for box in boxes { box.fail(TransportError.closed) }
            guard let app = st.appServer else {
                return nil
            }
            return try? st.sealApplication([closeFrame], tracking: [], protector: app)
        }
        if let bye { try? sendDatagram(bye) }
        inboundCont.finish()
        onClose?()
    }

    /// Processes an inbound UDP datagram from this peer; returns `true` on the packet that completes the handshake.
    // swiftlint:disable:next cyclomatic_complexity
    func handleDatagram(_ datagram: [UInt8]) async throws -> Bool {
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
        for pkt in decoded {
            switch pkt {
                case .initial(_, let scid, _, let pn, let frames):
                    let hadHS = core.withLock { $0.handshakeClient != nil }
                    core.withLock { st in
                        if !scid.isEmpty { st.clientSCID = scid }
                        recordRecvPN(pn, space: .initial, frames: frames, state: &st)
                    }
                    try await processFrames(frames, space: .initial)
                    if !hadHS, core.withLock({ $0.handshakeClient != nil }) {
                        installedNewKeys = true
                    }

                case .handshake(_, _, let pn, let frames):
                    let hadApp = core.withLock { $0.appClient != nil }
                    core.withLock {
                        recordRecvPN(pn, space: .handshake, frames: frames, state: &$0)
                    }
                    try await processFrames(frames, space: .handshake)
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
                        recordRecvPN(pn, space: .application, frames: frames, state: &st)
                    }
                    try await processFrames(frames, space: .application)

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
            let pass2 = try QUICPacketCodec.decodeDatagram(
                datagram,
                localCIDLength: snap2.0,
                initialProtector: nil,
                handshakeProtector: snap2.1,
                applicationProtector: snap2.2,
                nextApplicationProtector: snap2.3,
                currentKeyPhase: snap2.4,
                largestReceived: snap2.5
            )
            for pkt in pass2 {
                if case .handshake(_, _, let pn, let frames) = pkt {
                    core.withLock {
                        recordRecvPN(pn, space: .handshake, frames: frames, state: &$0)
                    }
                    try await processFrames(frames, space: .handshake)
                }
                else if case .shortHeader(let pn, _, let frames) = pkt {
                    core.withLock {
                        recordRecvPN(pn, space: .application, frames: frames, state: &$0)
                    }
                    try await processFrames(frames, space: .application)
                }
            }
        }

        try flushAcks()
        return !wasComplete && core.withLock(\.handshakeComplete)
    }

    deinit {
        // Cleanup is driven explicitly by close/shutdown.
    }
}
