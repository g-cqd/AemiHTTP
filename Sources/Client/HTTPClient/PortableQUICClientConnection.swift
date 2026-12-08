internal import AemiRuntime
internal import Crypto
internal import Dispatch
internal import HTTPCore
internal import HTTPQUIC
internal import HTTPTLS
internal import HTTPTLSRSA
internal import HTTPTransport
internal import Synchronization

//
//  PortableQUICClientConnection.swift
//  HTTPTransport
//
//  Portable QUIC v1 client (RFC 9000 + RFC 9001 + RFC 9002 PTO recovery) over a connected POSIX UDP
//  socket + in-house ``HTTPTLS`` TLS 1.3 + ``HTTPQUIC`` packet protection. Conforms directly to
//  ``QUICConnection`` & ``QUICClientDialer``, enabling HTTP/3 client requests on Linux (and macOS
//  without `Network.framework`) with zero external QUIC C dependencies.
//

#if canImport(Darwin)
    private import Darwin
#elseif canImport(Glibc)
    private import Glibc
#elseif canImport(Musl)
    private import Musl
#endif

/// A portable POSIX-UDP QUIC v1 client connection implementing ``QUICConnection``.
final class PortableQUICClientConnection: QUICConnection, Sendable {
    let peer: TransportAddress
    let fd: Int32
    /// Every send and receive on ``fd`` goes through the gate; the first close seals it before the
    /// number is released, so no late timer or task can write into a socket that reused it (CWE-672).
    let gate: DescriptorGate
    /// Closes ``fd`` exactly once, when the connection closes; injectable so tests can observe it.
    let releaseDescriptor: @Sendable (Int32) -> Void
    let alpnProtocols: [String]
    let inboundUniStream: AsyncStream<any QUICStream>
    let inboundUniCont: AsyncStream<any QUICStream>.Continuation

    struct CoreState {
        var tls: TLSClientConnection
        var peerConnectionID: [UInt8]
        var localConnectionID: [UInt8]
        var initialToken: [UInt8] = []
        var initialSend: QUICPacketProtection
        var initialReceive: QUICPacketProtection
        var handshakeSend: QUICPacketProtection?
        var handshakeReceive: QUICPacketProtection?
        var applicationSend: QUICPacketProtection?
        var applicationReceive: QUICPacketProtection?
        var applicationReceiveNext: QUICPacketProtection?
        var sendKeyPhase = false
        var receiveKeyPhase = false
        var initialClientHelloBytes: [UInt8] = []
        var originalDCID: [UInt8] = []
        var handledRetry = false
        /// The Source Connection ID of the Retry this client accepted, which the server must echo.
        var acceptedRetrySourceConnectionID: [UInt8]?
        var recovery = QUICLossRecovery()
        var nextPN: [QUICPacketSpace: UInt64] = [.initial: 0, .handshake: 0, .application: 0]
        var largestRecvPN: [QUICPacketSpace: UInt64] = [:]
        var receivedPackets: [QUICPacketSpace: QUICReceivedPackets] = [:]
        /// The peer's transport parameters, once the handshake delivered them.
        var peerTransportParameters: QUICTransportParameters?
        var ackNeeded: [QUICPacketSpace: Bool] = [:]
        var cryptoReassemblers: [QUICPacketSpace: QUICByteReassembler] = [:]
        var cryptoSendOffset: [QUICPacketSpace: UInt64] = [.initial: 0, .handshake: 0]
        var nextClientBidi: UInt64 = 0
        var nextClientUni: UInt64 = 2
        var streamSendOffset: [QUICStreamID: UInt64] = [:]
        var streamBoxes: [QUICStreamID: PortableQUICStream] = [:]
        /// RFC 9000 §13.2: when the 1-RTT ACK is due.
        var ackSchedule = QUICAckSchedule(
            maxAckDelay: .milliseconds(Int64(QUICTransportParameters().maxAckDelayMs))
        )
        /// RFC 9000 §2–§4: what the server may open and send, as advertised in ``localLimits``.
        var ledger = QUICStreamLedger(
            isServer: false,
            limits: PortableQUICClientConnection.localLimits
        )
        /// Streams the server lets this client open (RFC 9000 §4.6); zero until its parameters arrive.
        var peerBidiStreams = QUICSendCredit(limit: 0)
        var peerUniStreams = QUICSendCredit(limit: 0)
        var streamOpenWaiters: [UInt64: CheckedContinuation<Void, Never>] = [:]
        var nextStreamOpenWaiterID: UInt64 = 0
        var negotiatedALPN: String?
        var handshakeComplete = false
        var closed = false
    }

    let core: Mutex<CoreState>
    /// Sends a delayed 1-RTT ACK at its deadline.
    let ackTimer = QUICDeadlineTimer()
    /// Runs loss detection at its deadline (RFC 9002 §6.2).
    let lossTimer = QUICDeadlineTimer()

    /// The limits the client advertises in its transport parameters and then enforces.
    static let localLimits = QUICTransportParameters()
    let recvLoopTask = Mutex<Task<Void, Never>?>(nil)
    let cancelReadSource = Mutex<(@Sendable () -> Void)?>(nil)
    let inboundDatagrams: AsyncStream<[UInt8]>
    let inboundDatagramCont: AsyncStream<[UInt8]>.Continuation

    var negotiatedApplicationProtocol: String? {
        core.withLock(\.negotiatedALPN)
    }

    init(
        host: String,
        port: UInt16,
        fd: Int32,
        alpnProtocols: [String],
        anchors: TLSTrustAnchors,
        releaseDescriptor: @escaping @Sendable (Int32) -> Void = { _ = closeDescriptor($0) }
    ) {
        self.peer = TransportAddress(host: host, port: port)
        self.releaseDescriptor = releaseDescriptor
        self.alpnProtocols = alpnProtocols
        let (uniS, uniC) = AsyncStream<any QUICStream>.makeStream()
        self.inboundUniStream = uniS
        self.inboundUniCont = uniC
        let (dgS, dgC) = AsyncStream<[UInt8]>.makeStream(bufferingPolicy: .bufferingNewest(1_024))
        self.inboundDatagrams = dgS
        self.inboundDatagramCont = dgC
        self.fd = fd
        self.gate = DescriptorGate(fd)
        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)

        // Random 8-byte DCID & SCID
        let entropy = TLSSystemEntropy()
        let rand = entropy.serverRandom()
        let dcid = Array(rand[0 ..< 8])
        let scid = Array(rand[8 ..< 16])

        var tlsConfig = TLSClientConfiguration(serverName: host, trustRootsDER: [])
        tlsConfig.alpnProtocols = alpnProtocols
        tlsConfig.certificateVerifier = TLSRSACertificateVerifier()
        tlsConfig.middleboxCompatibilityMode = false
        // Keep Initial ClientHello inside a single 1200-byte unfragmented UDP datagram (RFC 9000 §14.1).
        tlsConfig.groups = [.x25519, .secp256r1]
        var transportParameters = Self.localLimits
        transportParameters.initialSourceConnectionID = scid
        tlsConfig.quicTransportParameters = transportParameters.encode()

        let tls = TLSClientConnection(configuration: tlsConfig, anchors: anchors)
        let (initClient, initServer) = QUICPacketProtection.initialProtectors(
            destinationConnectionID: dcid
        )
        self.core = Mutex(
            CoreState(
                tls: tls,
                peerConnectionID: dcid,
                localConnectionID: scid,
                initialSend: initClient,
                initialReceive: initServer,
                originalDCID: dcid
            )
        )
        startTimers()
    }

    func inboundStreams() -> AsyncStream<any QUICStream> { inboundUniStream }

    func performHandshake(timeout: Duration) async throws {
        // Start TLS ClientHello and transmit Initial packet
        let initialDatagram: [UInt8] = try core.withLock { st in
            try st.tls.start()
            let flights = st.tls.drainQUICHandshakeFlights()
            guard let ch = flights.first(where: { $0.level == 0 }) else {
                throw QUICProtocolError.handshakeFailed("TLS did not emit ClientHello")
            }
            let pn = st.nextPN[.initial] ?? 0
            st.nextPN[.initial] = pn + 1
            let off = st.cryptoSendOffset[.initial] ?? 0
            st.cryptoSendOffset[.initial] = off + UInt64(ch.bytes.count)
            let pkt = try QUICPacketCodec.encodeInitial(
                dcid: st.peerConnectionID,
                scid: st.localConnectionID,
                token: st.initialToken,
                packetNumber: pn,
                frames: [.crypto(offset: off, data: ch.bytes)],
                protector: st.initialSend,
                minimumDatagramSize: QUICPacketCodec.minimumInitialDatagramSize
            )
            st.initialClientHelloBytes = ch.bytes
            st.recovery.onPacketSent(
                space: .initial,
                packetNumber: pn,
                bytes: pkt.count,
                ackEliciting: true,
                frames: [.crypto(offset: off, data: ch.bytes)]
            )
            return pkt
        }
        try transmit(initialDatagram)
        scheduleLossDetection()

        startReadSource()
        let hsWaiter = Mutex<CheckedContinuation<Void, any Error>?>(nil)
        let hsOutcome = Mutex<Result<Void, any Error>?>(nil)
        let settleHS: @Sendable (Result<Void, any Error>) -> Void = { outcome in
            let w = hsWaiter.withLock { waiter -> CheckedContinuation<Void, any Error>? in
                guard hsOutcome.withLock({ $0 == nil }) else {
                    return nil
                }
                hsOutcome.withLock { $0 = outcome }
                let c = waiter
                waiter = nil
                return c
            }
            w?.resume(with: outcome)
        }
        startBackgroundReceiveLoop(
            onHandshakeComplete: { settleHS(.success(())) },
            onFailure: { err in settleHS(.failure(err)) }
        )

        // Lost Initial and Handshake packets are resent by the loss detection timer; this only
        // bounds how long the handshake may take.
        let handshakeDeadline = Task { [weak self] in
            try? await Task.sleep(for: timeout)
            guard let self, !Task.isCancelled, !core.withLock({ $0.handshakeComplete || $0.closed })
            else {
                return
            }
            settleHS(.failure(QUICProtocolError.timedOut))
        }
        defer { handshakeDeadline.cancel() }

        do {
            try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation {
                    (cont: CheckedContinuation<Void, any Error>) in
                    let existing = hsWaiter.withLock { waiter -> Result<Void, any Error>? in
                        if let res = hsOutcome.withLock(\.self) {
                            return res
                        }
                        if core.withLock(\.handshakeComplete) {
                            return .success(())
                        }
                        if Task.isCancelled {
                            return .failure(CancellationError())
                        }
                        waiter = cont
                        return nil
                    }
                    if let existing { cont.resume(with: existing) }
                }
            } onCancel: {
                settleHS(.failure(CancellationError()))
            }
        }
        catch {
            await close(errorCode: 0)
            throw error
        }
    }

    func close(errorCode: UInt64) async {
        await close(sending: .applicationClose(errorCode))
    }

    /// Closes the connection after `error`; a transport violation names its RFC 9000 §20.1 code.
    func close(after error: any Error) async {
        await close(sending: .closing(after: error))
    }

    private func close(sending closeFrame: QUICFrame?) async {
        var openers: [CheckedContinuation<Void, Never>] = []
        defer { for opener in openers { opener.resume() } }
        // Only the first close tears down: the descriptor number may since belong to another socket.
        let (first, goodbye) = core.withLock { st -> (Bool, [[UInt8]]) in
            guard !st.closed else {
                return (false, [])
            }
            st.closed = true
            openers = st.takeStreamOpenWaiters()
            let boxes = st.streamBoxes.values
            st.streamBoxes.removeAll()
            for box in boxes { box.fail(TransportError.closed) }
            return (true, closeFrame.map { st.sealClose($0) } ?? [])
        }
        guard first else {
            return
        }
        ackTimer.cancel()
        lossTimer.cancel()
        for packet in goodbye { try? transmit(packet) }
        // From here no send or receive reaches the number; the read source's cancel handler (or the
        // branch below) releases it only afterwards.
        _ = gate.seal()
        let cancelSource = cancelReadSource.withLock { s -> (@Sendable () -> Void)? in
            let existing = s
            s = nil
            return existing
        }
        if let cancelSource {
            cancelSource()
        }
        else {
            inboundDatagramCont.finish()
            releaseDescriptor(fd)
        }
        recvLoopTask.withLock { t in
            t?.cancel()
            t = nil
        }
        inboundUniCont.finish()
    }

    // MARK: - Outbound STREAM & RESET_STREAM

    deinit {
        // Cleanup is driven explicitly by close/shutdown.
    }
}
