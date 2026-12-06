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
final class PortableQUICClientConnection: QUICConnection, @unchecked Sendable {
    let peer: TransportAddress
    let fd: Int32
    let alpnProtocols: [String]
    let inboundUniStream: AsyncStream<any QUICStream>
    let inboundUniCont: AsyncStream<any QUICStream>.Continuation

    struct CoreState {
        var tls: TLSClientConnection
        var dcid: [UInt8]
        var scid: [UInt8]
        var retryToken: [UInt8] = []
        var initialClient: QUICPacketProtection
        var initialServer: QUICPacketProtection
        var handshakeClient: QUICPacketProtection?
        var handshakeServer: QUICPacketProtection?
        var appClient: QUICPacketProtection?
        var appServer: QUICPacketProtection?
        var appServerNext: QUICPacketProtection?
        var appClientKeyPhase = false
        var appServerKeyPhase = false
        var initialClientHelloBytes: [UInt8] = []
        var originalDCID: [UInt8] = []
        var handledRetry = false
        var recovery = QUICLossRecovery()
        var nextPN: [QUICPacketSpace: UInt64] = [.initial: 0, .handshake: 0, .application: 0]
        var largestRecvPN: [QUICPacketSpace: UInt64] = [:]
        var hasRecvPN: [QUICPacketSpace: Bool] = [:]
        var ackNeeded: [QUICPacketSpace: Bool] = [:]
        var cryptoReassemblers: [QUICPacketSpace: QUICByteReassembler] = [:]
        var cryptoSendOffset: [QUICPacketSpace: UInt64] = [.initial: 0, .handshake: 0]
        var lastInitialDatagram: [UInt8] = []
        var nextClientBidi: UInt64 = 0
        var nextClientUni: UInt64 = 2
        var streamSendOffset: [QUICStreamID: UInt64] = [:]
        var streamReassemblers: [QUICStreamID: QUICByteReassembler] = [:]
        var streamBoxes: [QUICStreamID: PortableQUICStream] = [:]
        var recvDataCount: UInt64 = 0
        var localMaxData: UInt64 = 4 * 1_024 * 1_024
        var streamRecvCount: [QUICStreamID: UInt64] = [:]
        var streamLocalMaxData: [QUICStreamID: UInt64] = [:]
        var negotiatedALPN: String?
        var handshakeComplete = false
        var closed = false
    }

    let core: Mutex<CoreState>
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
        anchors: TLSTrustAnchors
    ) {
        self.peer = TransportAddress(host: host, port: port)
        self.alpnProtocols = alpnProtocols
        let (uniS, uniC) = AsyncStream<any QUICStream>.makeStream()
        self.inboundUniStream = uniS
        self.inboundUniCont = uniC
        let (dgS, dgC) = AsyncStream<[UInt8]>.makeStream(bufferingPolicy: .bufferingNewest(1_024))
        self.inboundDatagrams = dgS
        self.inboundDatagramCont = dgC
        self.fd = fd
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
        tlsConfig.quicTransportParameters = QUICTransportParameters(
            initialSourceConnectionID: scid
        )
        .encode()

        let tls = TLSClientConnection(configuration: tlsConfig, anchors: anchors)
        let (initClient, initServer) = QUICPacketProtection.initialProtectors(
            destinationConnectionID: dcid
        )
        self.core = Mutex(
            CoreState(
                tls: tls,
                dcid: dcid,
                scid: scid,
                initialClient: initClient,
                initialServer: initServer,
                originalDCID: dcid
            )
        )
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
                dcid: st.dcid,
                scid: st.scid,
                token: st.retryToken,
                packetNumber: pn,
                frames: [.crypto(offset: off, data: ch.bytes)],
                protector: st.initialClient,
                minimumDatagramSize: 1_200
            )
            st.initialClientHelloBytes = ch.bytes
            st.lastInitialDatagram = pkt
            st.recovery.onPacketSent(
                space: .initial,
                packetNumber: pn,
                bytes: pkt.count,
                ackEliciting: true,
                frames: [.crypto(offset: off, data: ch.bytes)]
            )
            return pkt
        }
        try sendUDP(initialDatagram)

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

        let ptoTask = Task { [weak self] in
            let deadline = ContinuousClock.now.advanced(by: timeout)
            while !Task.isCancelled, ContinuousClock.now < deadline {
                try? await Task.sleep(for: .milliseconds(250))
                guard let self, !Task.isCancelled else {
                    return
                }
                if core.withLock({ $0.handshakeComplete || $0.closed }) {
                    return
                }
                let retry = core.withLock { st -> [UInt8]? in
                    st.handshakeClient == nil ? st.lastInitialDatagram : nil
                }
                if let retry, !retry.isEmpty {
                    try? sendUDP(retry)
                }
            }
            settleHS(.failure(QUICProtocolError.timedOut))
        }
        defer { ptoTask.cancel() }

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

    func openStream(direction: QUICStreamDirection) async -> any QUICStream {
        core.withLock { st in
            let rawID: UInt64
            if direction == .bidirectional {
                rawID = st.nextClientBidi
                st.nextClientBidi += 4
            }
            else {
                rawID = st.nextClientUni
                st.nextClientUni += 4
            }
            let sid = QUICStreamID(rawID)
            let box = PortableQUICStream(
                id: sid,
                direction: direction,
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
            return box
        }
    }

    func close(errorCode: UInt64) async {
        let bye: [UInt8]? = core.withLock { st in
            guard !st.closed else {
                return nil
            }
            st.closed = true
            let boxes = st.streamBoxes.values
            st.streamBoxes.removeAll()
            for box in boxes { box.fail(TransportError.closed) }
            guard let app = st.appClient else {
                return nil
            }
            let pn = st.nextPN[.application] ?? 0
            st.nextPN[.application] = pn + 1
            return try? QUICPacketCodec.encodeShortHeader(
                dcid: st.dcid,
                packetNumber: pn,
                frames: [
                    .connectionClose(
                        isApplication: true, errorCode: errorCode, frameType: nil, reason: ""
                    )
                ],
                protector: app
            )
        }
        if let bye { try? sendUDP(bye) }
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
            _ = Self.closeDescriptor(fd)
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
