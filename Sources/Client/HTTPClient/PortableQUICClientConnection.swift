internal import AemiRuntime
internal import Crypto
internal import Dispatch
internal import HTTPCore
internal import HTTPQUIC
public import HTTPTLS
internal import HTTPTLSRSA
public import HTTPTransport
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

/// Portable POSIX UDP + `HTTPTLS` + `HTTPQUIC` outbound QUIC v1 client dialer (works on Linux & macOS).
public struct PortableQUICClientDialer: QUICClientDialer {
    /// Custom TLS trust anchors; `nil` uses the system root bundle.
    public let trustAnchors: TLSTrustAnchors?
    /// Maximum duration allowed for the QUIC/TLS 1.3 handshake.
    public let handshakeTimeout: Duration
    /// Optional post-DNS IP address filter enforced before UDP `connect(2)` (SSRF guard).
    public let addressFilter: (@Sendable (IPAddress) -> Bool)?

    private static let dialOffloadPool = BlockingOffloadPool(width: 4, maxDepth: 256)

    /// Creates a portable QUIC v1 client dialer.
    public init(
        trustAnchors: TLSTrustAnchors? = nil,
        handshakeTimeout: Duration = .seconds(10),
        addressFilter: (@Sendable (IPAddress) -> Bool)? = nil
    ) {
        self.trustAnchors = trustAnchors
        self.handshakeTimeout = handshakeTimeout
        self.addressFilter = addressFilter
    }

    /// Dials `host:port` over UDP and completes a QUIC v1 / TLS 1.3 handshake.
    public func connect(
        host: String,
        port: UInt16,
        alpnProtocols: [String] = ["h3"]
    ) async throws -> any QUICConnection {
        let anchors = trustAnchors ?? TLSTrustAnchors.systemBundle()
        guard let anchors else {
            throw TransportError.tlsConfigurationFailed(
                "no system trust anchors available for QUIC client")
        }
        let filter = addressFilter
        let fd: Int32 = try await Self.dialOffloadPool
            .run {
                Result {
                    try PortableQUICClientConnection.openConnectedUDPSocket(
                        host: host, port: port, addressFilter: filter
                    )
                }
            }
            .get()
        let conn = PortableQUICClientConnection(
            host: host,
            port: port,
            fd: fd,
            alpnProtocols: alpnProtocols,
            anchors: anchors
        )
        try await conn.performHandshake(timeout: handshakeTimeout)
        return conn
    }
}

/// A portable POSIX-UDP QUIC v1 client connection implementing ``QUICConnection``.
final class PortableQUICClientConnection: QUICConnection, @unchecked Sendable {
    let peer: TransportAddress
    private let fd: Int32
    private let alpnProtocols: [String]
    private let inboundUniStream: AsyncStream<any QUICStream>
    private let inboundUniCont: AsyncStream<any QUICStream>.Continuation

    private struct CoreState {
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

    private let core: Mutex<CoreState>
    private let recvLoopTask = Mutex<Task<Void, Never>?>(nil)
    private let cancelReadSource = Mutex<(@Sendable () -> Void)?>(nil)
    private let inboundDatagrams: AsyncStream<[UInt8]>
    private let inboundDatagramCont: AsyncStream<[UInt8]>.Continuation

    var negotiatedApplicationProtocol: String? {
        core.withLock { $0.negotiatedALPN }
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
            destinationConnectionID: dcid)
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
                space: .initial, packetNumber: pn, bytes: pkt.count, ackEliciting: true,
                frames: [.crypto(offset: off, data: ch.bytes)])
            return pkt
        }
        try sendUDP(initialDatagram)

        startReadSource()
        let hsWaiter = Mutex<CheckedContinuation<Void, any Error>?>(nil)
        let hsOutcome = Mutex<Result<Void, any Error>?>(nil)
        let settleHS: @Sendable (Result<Void, any Error>) -> Void = { outcome in
            let w = hsWaiter.withLock { waiter -> CheckedContinuation<Void, any Error>? in
                guard hsOutcome.withLock({ $0 == nil }) else { return nil }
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
                guard let self, !Task.isCancelled else { return }
                if self.core.withLock({ $0.handshakeComplete || $0.closed }) { return }
                let retry = self.core.withLock { st -> [UInt8]? in
                    st.handshakeClient == nil ? st.lastInitialDatagram : nil
                }
                if let retry, !retry.isEmpty {
                    try? self.sendUDP(retry)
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
                        if let res = hsOutcome.withLock({ $0 }) { return res }
                        if core.withLock({ $0.handshakeComplete }) { return .success(()) }
                        if Task.isCancelled { return .failure(CancellationError()) }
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

    func openStream(direction: QUICStreamDirection) async throws -> any QUICStream {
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
                    try self.sendStreamData(streamID: id, bytes: b, fin: f)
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
            guard !st.closed else { return nil }
            st.closed = true
            let boxes = st.streamBoxes.values
            st.streamBoxes.removeAll()
            for box in boxes { box.fail(TransportError.closed) }
            guard let app = st.appClient else { return nil }
            let pn = st.nextPN[.application] ?? 0
            st.nextPN[.application] = pn + 1
            return try? QUICPacketCodec.encodeShortHeader(
                dcid: st.dcid,
                packetNumber: pn,
                frames: [
                    .connectionClose(
                        isApplication: true, errorCode: errorCode, frameType: nil, reason: "")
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

    private func sendStreamData(streamID: QUICStreamID, bytes: [UInt8], fin: Bool) throws {
        // Chunk into <= 1150-byte 1-RTT UDP datagrams so every datagram fits comfortably inside 1280 MTU
        let maxChunk = 1_150
        var idx = 0
        repeat {
            let end = min(idx + maxChunk, bytes.count)
            let chunk = idx < end ? Array(bytes[idx ..< end]) : []
            let isLast = end == bytes.count
            let pkt: [UInt8] = try core.withLock { st in
                guard !st.closed, let app = st.appClient else { throw TransportError.closed }
                let off = st.streamSendOffset[streamID] ?? 0
                st.streamSendOffset[streamID] = off + UInt64(chunk.count)
                let pn = st.nextPN[.application] ?? 0
                st.nextPN[.application] = pn + 1
                var frames: [QUICFrame] = [
                    .stream(id: streamID.rawValue, offset: off, fin: fin && isLast, data: chunk)
                ]
                if st.ackNeeded[.application] == true, let largest = st.largestRecvPN[.application]
                {
                    frames.append(.ack(largest: largest, delay: 0, firstRange: 0, extraRanges: []))
                    st.ackNeeded[.application] = false
                }
                let encoded = try QUICPacketCodec.encodeShortHeader(
                    dcid: st.dcid,
                    packetNumber: pn,
                    keyPhase: st.appClientKeyPhase,
                    frames: frames,
                    protector: app
                )
                st.recovery.onPacketSent(
                    space: .application,
                    packetNumber: pn,
                    bytes: encoded.count,
                    ackEliciting: true,
                    frames: frames
                )
                return encoded
            }
            try sendUDP(pkt)
            idx = end
        } while idx < bytes.count
    }

    private func sendResetStream(streamID: QUICStreamID, errorCode: UInt64) {
        let pkt: [UInt8]? = core.withLock { st in
            guard !st.closed, let app = st.appClient else { return nil }
            let finalSize = st.streamSendOffset[streamID] ?? 0
            let pn = st.nextPN[.application] ?? 0
            st.nextPN[.application] = pn + 1
            return try? QUICPacketCodec.encodeShortHeader(
                dcid: st.dcid,
                packetNumber: pn,
                frames: [
                    .resetStream(
                        streamID: streamID.rawValue, errorCode: errorCode, finalSize: finalSize)
                ],
                protector: app
            )
        }
        if let pkt { try? sendUDP(pkt) }
    }

    // MARK: - Inbound Datagram Processing

    private func startReadSource() {
        let sockFD = fd
        let cont = inboundDatagramCont
        let ioQueue = DispatchQueue(label: "aemi.quic.client.udp", qos: .userInitiated)
        let source = DispatchSource.makeReadSource(fileDescriptor: sockFD, queue: ioQueue)
        source.setEventHandler {
            var buf = [UInt8](repeating: 0, count: 65_536)
            while true {
                let n = buf.withUnsafeMutableBytes { raw -> Int in
                    guard let base = raw.baseAddress else { return -1 }
                    #if canImport(Darwin)
                        return unsafe Darwin.recv(sockFD, base, raw.count, 0)
                    #else
                        return unsafe Glibc.recv(sockFD, base, raw.count, 0)
                    #endif
                }
                guard n > 0 else { break }
                cont.yield(Array(buf.prefix(n)))
            }
        }
        source.setCancelHandler {
            cont.finish()
            _ = Self.closeDescriptor(sockFD)
        }
        source.resume()
        let box = SendableReadSource(source)
        let cancelSource: @Sendable () -> Void = { box.cancel() }
        cancelReadSource.withLock { $0 = cancelSource }
    }

    private func startBackgroundReceiveLoop(
        onHandshakeComplete: @escaping @Sendable () -> Void,
        onFailure: @escaping @Sendable (any Error) -> Void
    ) {
        let stream = inboundDatagrams
        let task = Task { [weak self] in
            var signaledReady = false
            for await dgram in stream {
                guard let self else { return }
                if self.core.withLock({ $0.closed }) { return }
                do {
                    try await self.handleIncomingDatagram(dgram)
                    if !signaledReady, self.core.withLock({ $0.handshakeComplete }) {
                        signaledReady = true
                        onHandshakeComplete()
                    }
                }
                catch {
                    if !signaledReady { onFailure(error) }
                    await self.close(errorCode: 0)
                    return
                }
            }
            if !signaledReady {
                onFailure(TransportError.closed)
            }
        }
        recvLoopTask.withLock { $0 = task }
    }

    private func handleIncomingDatagram(_ datagram: [UInt8]) async throws {
        // Decode packets iteratively so if an Initial packet installs Handshake keys, a coalesced
        // Handshake packet in the same datagram can be decrypted on a second pass!
        let snapshot = core.withLock { st in
            (
                st.scid.count,
                st.initialServer,
                st.handshakeServer,
                st.appServer,
                st.largestRecvPN
            )
        }
        let decoded = try QUICPacketCodec.decodeDatagram(
            datagram,
            localCIDLength: snapshot.0,
            initialProtector: snapshot.1,
            handshakeProtector: snapshot.2,
            applicationProtector: snapshot.3,
            largestReceived: snapshot.4
        )
        var installedNewKeys = false
        for pkt in decoded {
            switch pkt {
                case .retry(_, let scid, let token, let rawRetry):
                    // RFC 9001 §5.8: verify Retry Integrity Tag against original DCID, then switch DCID & resend ClientHello with token
                    let resend: [UInt8]? = try core.withLock { st in
                        guard !st.handledRetry,
                            QUICPacketProtection.verifyRetryPacket(
                                rawRetry, originalDestinationConnectionID: st.originalDCID)
                        else { return nil }
                        st.handledRetry = true
                        st.dcid = scid
                        st.retryToken = token
                        let (ic, isrv) = QUICPacketProtection.initialProtectors(
                            destinationConnectionID: scid)
                        st.initialClient = ic
                        st.initialServer = isrv
                        let pn = st.nextPN[.initial] ?? 0
                        st.nextPN[.initial] = pn + 1
                        let pkt = try QUICPacketCodec.encodeInitial(
                            dcid: st.dcid,
                            scid: st.scid,
                            token: st.retryToken,
                            packetNumber: pn,
                            frames: [.crypto(offset: 0, data: st.initialClientHelloBytes)],
                            protector: st.initialClient,
                            minimumDatagramSize: 1_200
                        )
                        st.lastInitialDatagram = pkt
                        return pkt
                    }
                    if let resend { try sendUDP(resend) }

                case .initial(_, let scid, _, let pn, let frames):
                    let hadHS = core.withLock { $0.handshakeServer != nil }
                    core.withLock { st in
                        if !scid.isEmpty { st.dcid = scid }
                        recordRecvPN(pn, space: .initial, frames: frames, state: &st)
                    }
                    try await processFrames(frames, space: .initial)
                    if !hadHS && core.withLock({ $0.handshakeServer != nil }) {
                        installedNewKeys = true
                    }

                case .handshake(_, _, let pn, let frames):
                    let hadApp = core.withLock { $0.appServer != nil }
                    core.withLock { st in
                        recordRecvPN(pn, space: .handshake, frames: frames, state: &st)
                    }
                    try await processFrames(frames, space: .handshake)
                    if !hadApp && core.withLock({ $0.appServer != nil }) { installedNewKeys = true }

                case .shortHeader(let pn, let keyPhase, let frames):
                    core.withLock { st in
                        if keyPhase != st.appServerKeyPhase, let nextS = st.appServerNext {
                            st.appServer = nextS
                            st.appServerNext = nextS.updatedKeyPhase()
                            st.appServerKeyPhase = keyPhase
                            if let curC = st.appClient {
                                st.appClient = curC.updatedKeyPhase()
                                st.appClientKeyPhase.toggle()
                            }
                        }
                    }
                    core.withLock { st in
                        recordRecvPN(pn, space: .application, frames: frames, state: &st)
                    }
                    try await processFrames(frames, space: .application)
            }
        }

        // If decoding Initial installed Handshake keys (or Handshake installed 1-RTT keys), re-decode
        // the same coalesced datagram once so coalesced Handshake/1-RTT packets aren't missed!
        if installedNewKeys {
            let snap2 = core.withLock { st in
                (st.scid.count, st.handshakeServer, st.appServer, st.largestRecvPN)
            }
            let pass2 = try QUICPacketCodec.decodeDatagram(
                datagram,
                localCIDLength: snap2.0,
                initialProtector: nil,
                handshakeProtector: snap2.1,
                applicationProtector: snap2.2,
                largestReceived: snap2.3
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

        // Flush pending ACKs / flow-control updates / TLS Finished flight
        try flushPendingControlPackets()
    }

    private func recordRecvPN(
        _ pn: UInt64, space: QUICPacketSpace, frames: [QUICFrame], state: inout CoreState
    ) {
        if state.hasRecvPN[space] != true || pn > (state.largestRecvPN[space] ?? 0) {
            state.largestRecvPN[space] = pn
            state.hasRecvPN[space] = true
        }
        let isAckEliciting = frames.contains { frame in
            switch frame {
                case .ack, .padding, .connectionClose: false
                default: true
            }
        }
        if isAckEliciting {
            state.ackNeeded[space] = true
        }
    }

    private func processFrames(_ frames: [QUICFrame], space: QUICPacketSpace) async throws {
        var cryptoChunks: [UInt8] = []
        var newUniBoxes: [PortableQUICStream] = []
        var streamDeliveries: [(PortableQUICStream, [UInt8], Bool)] = []
        var pathResponses: [[UInt8]] = []
        var closeError: QUICProtocolError?

        core.withLock { st in
            for frame in frames {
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
                                        try? sendUDP(p)
                                    }
                                }
                            }
                        }

                    case .crypto(let offset, let data):
                        var reasm = st.cryptoReassemblers[space] ?? QUICByteReassembler()
                        let (ready, _) = reasm.insert(offset: offset, data: data)
                        st.cryptoReassemblers[space] = reasm
                        if !ready.isEmpty { cryptoChunks.append(contentsOf: ready) }

                    case .stream(let rawID, let offset, let fin, let data):
                        let sid = QUICStreamID(rawID)
                        let box: PortableQUICStream
                        if let existing = st.streamBoxes[sid] {
                            box = existing
                        }
                        else {
                            let dir: QUICStreamDirection =
                                sid.isBidirectional ? .bidirectional : .unidirectional
                            box = PortableQUICStream(
                                id: sid,
                                direction: dir,
                                send: { [weak self] id, b, f in
                                    guard let self else { throw TransportError.closed }
                                    try self.sendStreamData(streamID: id, bytes: b, fin: f)
                                },
                                reset: { [weak self] id, code in
                                    self?.sendResetStream(streamID: id, errorCode: code)
                                }
                            )
                            st.streamBoxes[sid] = box
                            st.streamLocalMaxData[sid] = 1 * 1_024 * 1_024
                            newUniBoxes.append(box)
                        }
                        var reasm = st.streamReassemblers[sid] ?? QUICByteReassembler()
                        let (ready, reachedFin) = reasm.insert(offset: offset, data: data, fin: fin)
                        st.streamReassemblers[sid] = reasm
                        if !ready.isEmpty || reachedFin {
                            streamDeliveries.append((box, ready, reachedFin))
                        }
                        st.recvDataCount += UInt64(data.count)
                        st.streamRecvCount[sid, default: 0] += UInt64(data.count)

                    case .pathChallenge(let bytes):
                        pathResponses.append(bytes)

                    case .connectionClose(_, let code, _, let reason):
                        closeError = .connectionClosed(errorCode: code, reason: reason)

                    case .resetStream(let rawID, let code, _):
                        let sid = QUICStreamID(rawID)
                        if let box = st.streamBoxes.removeValue(forKey: sid) {
                            box.fail(
                                QUICProtocolError.connectionClosed(
                                    errorCode: code, reason: "stream reset"))
                        }

                    default:
                        break
                }
            }
        }

        if let closeError {
            await close(errorCode: 0)
            throw closeError
        }

        for box in newUniBoxes { inboundUniCont.yield(box) }
        for (box, bytes, fin) in streamDeliveries { box.deliver(bytes, fin: fin) }

        if !pathResponses.isEmpty {
            let pkts: [[UInt8]] = core.withLock { st in
                guard let app = st.appClient else { return [] }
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
            for p in pkts { try? sendUDP(p) }
        }

        // Feed reassembled CRYPTO bytes into HTTPTLS (async because X.509 validation is async)
        if !cryptoChunks.isEmpty {
            var tlsCopy = core.withLock { $0.tls }
            let events = try await tlsCopy.receiveQUICCrypto(cryptoChunks)
            let flights = tlsCopy.drainQUICHandshakeFlights()
            let outboundPackets: [[UInt8]] = try core.withLock { st in
                st.tls = tlsCopy
                if let hs = tlsCopy.quicHandshakeSecrets, st.handshakeClient == nil {
                    st.handshakeClient = QUICPacketProtection(
                        suite: hs.suite, trafficSecret: hs.client)
                    st.handshakeServer = QUICPacketProtection(
                        suite: hs.suite, trafficSecret: hs.server)
                }
                if let app = tlsCopy.quicApplicationSecrets, st.appClient == nil {
                    st.appClient = QUICPacketProtection(suite: app.suite, trafficSecret: app.client)
                    let sApp = QUICPacketProtection(suite: app.suite, trafficSecret: app.server)
                    st.appServer = sApp
                    st.appServerNext = sApp.updatedKeyPhase()
                }
                for ev in events {
                    if case .handshakeCompleted(let params) = ev {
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
                                ))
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
            for pkt in outboundPackets { try sendUDP(pkt) }
        }
    }

    private func flushPendingControlPackets() throws {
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
                        .ack(largest: largest, delay: 0, firstRange: 0, extraRanges: []))
                    st.ackNeeded[.application] = false
                }
                if st.recvDataCount + 2 * 1_024 * 1_024 >= st.localMaxData {
                    st.localMaxData = st.recvDataCount + 4 * 1_024 * 1_024
                    appFrames.append(.maxData(st.localMaxData))
                }
                for (sid, received) in st.streamRecvCount {
                    let curMax = st.streamLocalMaxData[sid] ?? (1 * 1_024 * 1_024)
                    if received + 512 * 1_024 >= curMax {
                        let nextMax = received + 1 * 1_024 * 1_024
                        st.streamLocalMaxData[sid] = nextMax
                        appFrames.append(.maxStreamData(streamID: sid.rawValue, maximum: nextMax))
                    }
                }
                if !appFrames.isEmpty {
                    let pn = st.nextPN[.application] ?? 0
                    st.nextPN[.application] = pn + 1
                    out.append(
                        try QUICPacketCodec.encodeShortHeader(
                            dcid: st.dcid,
                            packetNumber: pn,
                            frames: appFrames,
                            protector: app
                        )
                    )
                }
            }
            return out
        }
        for pkt in packets { try sendUDP(pkt) }
    }

    // MARK: - POSIX UDP Socket

    static func openConnectedUDPSocket(
        host: String, port: UInt16, addressFilter: (@Sendable (IPAddress) -> Bool)? = nil
    ) throws -> Int32 {
        var hints = unsafe addrinfo()
        #if canImport(Darwin)
            unsafe hints.ai_socktype = SOCK_DGRAM
        #else
            unsafe hints.ai_socktype = Int32(SOCK_DGRAM.rawValue)
        #endif
        unsafe hints.ai_family = AF_UNSPEC
        var result: UnsafeMutablePointer<addrinfo>?
        let status = host.withCString { h in
            String(port)
                .withCString { p in
                    unsafe getaddrinfo(h, p, &hints, &result)
                }
        }
        guard status == 0, let first = unsafe result else {
            throw TransportError.ioFailed("UDP DNS resolution failed for \(host):\(port)")
        }
        defer { unsafe freeaddrinfo(first) }
        var rejectedByFilter = false
        // Try IPv4 first, then IPv6 (avoids UDP `connect(::1)` silently succeeding against an IPv4-only listener).
        for preferredFamily in [AF_INET, AF_INET6] {
            var cur: UnsafeMutablePointer<addrinfo>? = unsafe first
            while let info = unsafe cur {
                let family = unsafe info.pointee.ai_family
                if family == preferredFamily,
                    let sa = unsafe info.pointee.ai_addr
                {
                    let saLen = Int(unsafe info.pointee.ai_addrlen)
                    if let addressFilter {
                        guard
                            let ip = unsafe Self.extractIPAddress(
                                from: sa, length: saLen, family: family
                            ),
                            addressFilter(ip)
                        else {
                            rejectedByFilter = true
                            unsafe cur = info.pointee.ai_next
                            continue
                        }
                    }
                    let sock = socket(
                        family,
                        unsafe info.pointee.ai_socktype,
                        unsafe info.pointee.ai_protocol
                    )
                    if sock >= 0 {
                        if unsafe connect(sock, sa, unsafe info.pointee.ai_addrlen) == 0 {
                            return sock
                        }
                        _ = Self.closeDescriptor(sock)
                    }
                }
                unsafe cur = info.pointee.ai_next
            }
        }
        if rejectedByFilter {
            throw TransportError.ioFailed(
                "UDP connect \(host):\(port) failed: address refused by policy"
            )
        }
        throw TransportError.ioFailed("UDP connect failed for \(host):\(port)")
    }

    private static func extractIPAddress(
        from address: UnsafePointer<sockaddr>,
        length: Int,
        family: Int32
    ) -> IPAddress? {
        if family == AF_INET, length >= MemoryLayout<sockaddr_in>.size {
            let sin = unsafe UnsafeRawPointer(address).loadUnaligned(as: sockaddr_in.self)
            return .v4(UInt32(bigEndian: sin.sin_addr.s_addr))
        }
        if family == AF_INET6, length >= MemoryLayout<sockaddr_in6>.size {
            let sin6 = unsafe UnsafeRawPointer(address).loadUnaligned(as: sockaddr_in6.self)
            var raw = sin6.sin6_addr
            return withUnsafeBytes(of: &raw) { buf in
                var high: UInt64 = 0
                var low: UInt64 = 0
                for i in 0 ..< 8 { high = (high << 8) | UInt64(unsafe buf[i]) }
                for i in 8 ..< 16 { low = (low << 8) | UInt64(unsafe buf[i]) }
                if high == 0, low >> 32 == 0xffff {
                    return .v4(UInt32(truncatingIfNeeded: low))
                }
                return .v6(high: high, low: low)
            }
        }
        return nil
    }

    private func sendUDP(_ bytes: [UInt8]) throws {
        let sent = bytes.withUnsafeBytes { raw -> Int in
            guard let base = raw.baseAddress else { return 0 }
            #if canImport(Darwin)
                return unsafe Darwin.send(fd, base, raw.count, 0)
            #else
                return unsafe Glibc.send(fd, base, raw.count, 0)
            #endif
        }
        if sent < 0 {
            throw TransportError.ioFailed("UDP send failed (errno \(errno))")
        }
    }

    private static func closeDescriptor(_ fd: Int32) -> Int32 {
        #if canImport(Darwin)
            return Darwin.close(fd)
        #else
            return Glibc.close(fd)
        #endif
    }
}

private final class SendableReadSource: @unchecked Sendable {
    private let source: any DispatchSourceRead
    init(_ source: any DispatchSourceRead) { self.source = source }
    func cancel() { source.cancel() }
}
