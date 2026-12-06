//
//  PortableQUICServerTransport.swift
//  HTTPQUIC
//
//  Portable POSIX-UDP QUIC v1 server transport (RFC 9000 + RFC 9001 + RFC 9002) conforming to
//  ``QUICServerTransport`` and ``QUICConnection``. Driven by in-house ``HTTPTLS`` TLS 1.3 +
//  ``HTTPQUIC`` packet/header protection, enabling HTTP/3 on Linux and macOS with zero C QUIC
//  dependencies.
//

internal import Crypto
internal import Dispatch
public import HTTPCore
public import HTTPTLS
internal import HTTPTLSRSA
public import HTTPTransport
internal import Synchronization

#if canImport(Darwin)
    private import Darwin
#elseif canImport(Glibc)
    private import Glibc
#elseif canImport(Musl)
    private import Musl
#endif

/// Portable POSIX UDP QUIC v1 server transport conforming to ``QUICServerTransport``.
public final class PortableQUICServerTransport: QUICServerTransport, @unchecked Sendable {
    private let host: String
    private let requestedPort: UInt16
    private let identitySelector: any TLSIdentitySelector
    private let alpnProtocols: [String]

    private struct PeerKey: Hashable, Sendable {
        let addrBytes: [UInt8]
    }

    private struct State {
        var fd: Int32 = -1
        var boundPort: UInt16 = 0
        var boundEndpoint: BindEndpoint?
        var sessions: [PeerKey: PortableQUICServerConnection] = [:]
        var loopTask: Task<Void, Never>?
        var cancelReadSource: (@Sendable () -> Void)?
        var continuation: AsyncStream<any QUICConnection>.Continuation?
        var closed = false
    }

    private let state = Mutex(State())

    /// Actual UDP port bound once started (resolves ephemeral port `0`).
    public var boundPort: UInt16 { state.withLock { $0.boundPort } }
    /// Bound UDP endpoint metadata once started.
    public var boundEndpoint: BindEndpoint? { state.withLock { $0.boundEndpoint } }

    /// Creates a portable QUIC v1 server listener bound to `host:port` using `identity` and `alpnProtocols` (default `["h3"]`).
    public init(
        host: String = "127.0.0.1",
        port: UInt16 = 0,
        identity: any TLSIdentityProvider,
        alpnProtocols: [String] = ["h3"]
    ) {
        self.host = host
        self.requestedPort = port
        self.identitySelector = TLSIdentityCatalog(defaultIdentity: identity)
        self.alpnProtocols = alpnProtocols
    }

    /// Creates a portable QUIC v1 server listener with SNI-selecting `identitySelector`.
    public init(
        host: String = "127.0.0.1",
        port: UInt16 = 0,
        identitySelector: any TLSIdentitySelector,
        alpnProtocols: [String] = ["h3"]
    ) {
        self.host = host
        self.requestedPort = port
        self.identitySelector = identitySelector
        self.alpnProtocols = alpnProtocols
    }

    /// Binds the UDP socket and begins accepting QUIC v1 connections.
    public func start(
        admission: ConnectionAdmission?
    ) async throws -> AsyncStream<any QUICConnection> {
        let (fd, actualPort) = try Self.bindUDPSocket(host: host, port: requestedPort)
        let (stream, continuation) = AsyncStream<any QUICConnection>.makeStream()
        let endpoint = BindEndpoint(
            address: host, family: host.contains(":") ? .ipv6 : .ipv4, port: actualPort)

        state.withLock { st in
            st.fd = fd
            st.boundPort = actualPort
            st.boundEndpoint = endpoint
            st.continuation = continuation
        }

        // Mark UDP socket non-blocking and drive reads via event-driven DispatchSource so we never
        // occupy a Swift cooperative pool thread with blocking poll(2) calls.
        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        let (dgramStream, dgramCont) = AsyncStream<
            (dgram: [UInt8], peerBytes: [UInt8], peerAddr: TransportAddress)
        >
        .makeStream(bufferingPolicy: .bufferingNewest(1_024))
        let ioQueue = DispatchQueue(label: "aemi.quic.server.udp", qos: .userInitiated)
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: ioQueue)
        source.setEventHandler {
            var buf = [UInt8](repeating: 0, count: 65_536)
            while true {
                var storage = sockaddr_storage()
                var addrLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
                let n: Int = buf.withUnsafeMutableBytes { raw in
                    guard let base = raw.baseAddress else { return -1 }
                    return withUnsafeMutablePointer(to: &storage) { ptr in
                        unsafe ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                            #if canImport(Darwin)
                                return unsafe Darwin.recvfrom(fd, base, raw.count, 0, sa, &addrLen)
                            #else
                                return unsafe Glibc.recvfrom(fd, base, raw.count, 0, sa, &addrLen)
                            #endif
                        }
                    }
                }
                guard n > 0 else { break }
                let dgram = Array(buf.prefix(n))
                let peerBytes: [UInt8] = withUnsafeBytes(of: &storage) {
                    Array($0.prefix(Int(addrLen)))
                }
                let peerAddr = Self.extractTransportAddress(storage: storage)
                dgramCont.yield((dgram, peerBytes, peerAddr))
            }
        }
        source.setCancelHandler {
            dgramCont.finish()
            #if canImport(Darwin)
                _ = Darwin.close(fd)
            #else
                _ = Glibc.close(fd)
            #endif
        }
        source.resume()
        let box = SendableReadSource(source)
        let cancelSource: @Sendable () -> Void = { box.cancel() }
        state.withLock { $0.cancelReadSource = cancelSource }

        let task = Task { [weak self] in
            for await (dgram, peerBytes, peerAddr) in dgramStream {
                guard let self else { return }
                if self.state.withLock({ $0.closed }) { return }
                let key = PeerKey(addrBytes: peerBytes)

                let existingSession = self.state.withLock { $0.sessions[key] }
                let session: PortableQUICServerConnection
                let isNew: Bool
                if let existingSession {
                    session = existingSession
                    isNew = false
                }
                else {
                    // Only create a new server session on an Initial long-header packet (RFC 9000 §17.2.2)
                    guard dgram.count >= 7, (dgram[0] & 0xC0) == 0xC0, ((dgram[0] & 0x30) >> 4) == 0
                    else {
                        continue
                    }
                    let dcidLen = Int(dgram[5])
                    guard 6 + dcidLen + 1 <= dgram.count else { continue }
                    let clientDCID = Array(dgram[6 ..< (6 + dcidLen)])
                    let scidLen = Int(dgram[6 + dcidLen])
                    guard 7 + dcidLen + scidLen <= dgram.count else { continue }
                    let clientSCID = Array(dgram[(7 + dcidLen) ..< (7 + dcidLen + scidLen)])

                    // Enforce admission BEFORE allocating TLS/QUIC state (CWE-400 / audit F8).
                    let ticket: AdmissionTicket?
                    switch admission?.admit(host: peerAddr.host) {
                        case .rejectedTotal, .rejectedHost:
                            continue
                        case .admitted(let charged, _):
                            ticket = charged
                        case nil:
                            ticket = nil
                    }

                    let sendToPeer: @Sendable ([UInt8]) throws -> Void = { bytes in
                        try Self.sendUDP(fd: fd, bytes: bytes, to: peerBytes)
                    }
                    let conn = PortableQUICServerConnection(
                        peer: peerAddr,
                        clientOriginalDCID: clientDCID,
                        clientSCID: clientSCID,
                        identitySelector: self.identitySelector,
                        alpnProtocols: self.alpnProtocols,
                        admissionTicket: ticket,
                        sendDatagram: sendToPeer,
                        onClose: { [weak self] in
                            self?.state.withLock { _ = $0.sessions.removeValue(forKey: key) }
                        }
                    )
                    self.state.withLock { st in
                        st.sessions[key] = conn
                    }
                    session = conn
                    isNew = true
                }

                do {
                    let becameReady = try await session.handleDatagram(dgram)
                    if becameReady || (isNew && session.isReady) {
                        if session.markYielded() {
                            self.state.withLock { $0.continuation }?.yield(session)
                        }
                    }
                }
                catch {
                    await session.close(errorCode: 0x0101)
                    self.state.withLock { _ = $0.sessions.removeValue(forKey: key) }
                }
            }
        }
        state.withLock { $0.loopTask = task }
        return stream
    }

    /// Stops accepting datagrams and closes the bound UDP socket and active sessions.
    public func shutdown() async {
        let (fd, cancelSource, sessions, cont, task) = state.withLock {
            st -> (
                Int32, (@Sendable () -> Void)?, [PortableQUICServerConnection],
                AsyncStream<any QUICConnection>.Continuation?, Task<Void, Never>?
            ) in
            st.closed = true
            let f = st.fd
            st.fd = -1
            let src = st.cancelReadSource
            st.cancelReadSource = nil
            let s = Array(st.sessions.values)
            st.sessions.removeAll()
            let c = st.continuation
            st.continuation = nil
            let t = st.loopTask
            st.loopTask = nil
            return (f, src, s, c, t)
        }
        cancelSource?()
        task?.cancel()
        for s in sessions { await s.close(errorCode: 0x0100) }
        cont?.finish()
        if cancelSource == nil, fd >= 0 {
            #if canImport(Darwin)
                _ = Darwin.close(fd)
            #else
                _ = Glibc.close(fd)
            #endif
        }
    }

    // MARK: - POSIX UDP helpers

    private static func bindUDPSocket(host: String, port: UInt16) throws -> (Int32, UInt16) {
        var hints = addrinfo()
        #if canImport(Darwin)
            hints.ai_socktype = SOCK_DGRAM
        #else
            hints.ai_socktype = Int32(SOCK_DGRAM.rawValue)
        #endif
        hints.ai_family = host.contains(":") ? AF_INET6 : AF_INET
        hints.ai_flags = AI_PASSIVE
        var result: UnsafeMutablePointer<addrinfo>?
        let status = host.withCString { h in
            String(port).withCString { p in unsafe getaddrinfo(h, p, &hints, &result) }
        }
        guard status == 0, let info = unsafe result else {
            throw TransportError.bindFailed("UDP getaddrinfo failed for \(host):\(port)")
        }
        defer { unsafe freeaddrinfo(info) }

        let sock = socket(
            info.pointee.ai_family, info.pointee.ai_socktype, info.pointee.ai_protocol)
        guard sock >= 0 else {
            throw TransportError.bindFailed("UDP socket() failed (errno \(errno))")
        }
        var one: Int32 = 1
        _ = unsafe setsockopt(
            sock, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        guard unsafe bind(sock, info.pointee.ai_addr, info.pointee.ai_addrlen) == 0 else {
            let err = errno
            #if canImport(Darwin)
                _ = Darwin.close(sock)
            #else
                _ = Glibc.close(sock)
            #endif
            throw TransportError.bindFailed("UDP bind(\(host):\(port)) failed (errno \(err))")
        }

        var bound = sockaddr_storage()
        var boundLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
        _ = withUnsafeMutablePointer(to: &bound) { ptr in
            unsafe ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                unsafe getsockname(sock, sa, &boundLen)
            }
        }
        let realizedPort: UInt16
        if bound.ss_family == sa_family_t(AF_INET) {
            let sin = withUnsafeBytes(of: &bound) { unsafe $0.load(as: sockaddr_in.self) }
            realizedPort = UInt16(bigEndian: sin.sin_port)
        }
        else {
            let sin6 = withUnsafeBytes(of: &bound) { unsafe $0.load(as: sockaddr_in6.self) }
            realizedPort = UInt16(bigEndian: sin6.sin6_port)
        }
        return (sock, realizedPort)
    }

    private static func sendUDP(fd: Int32, bytes: [UInt8], to addrBytes: [UInt8]) throws {
        guard fd >= 0 else { throw TransportError.closed }
        let sent: Int = bytes.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return 0 }
            return addrBytes.withUnsafeBytes { aRaw in
                guard let aBase = aRaw.baseAddress else { return -1 }
                let sa = unsafe aBase.assumingMemoryBound(to: sockaddr.self)
                #if canImport(Darwin)
                    return unsafe Darwin.sendto(fd, base, raw.count, 0, sa, socklen_t(aRaw.count))
                #else
                    return unsafe Glibc.sendto(fd, base, raw.count, 0, sa, socklen_t(aRaw.count))
                #endif
            }
        }
        if sent < 0 {
            throw TransportError.ioFailed("UDP sendto failed (errno \(errno))")
        }
    }

    private static func extractTransportAddress(storage: sockaddr_storage) -> TransportAddress {
        var copy = storage
        var hostBuf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        var port: UInt16 = 0
        if copy.ss_family == sa_family_t(AF_INET) {
            let sin = withUnsafeBytes(of: &copy) { unsafe $0.load(as: sockaddr_in.self) }
            port = UInt16(bigEndian: sin.sin_port)
            var addr = sin.sin_addr
            _ = unsafe inet_ntop(AF_INET, &addr, &hostBuf, socklen_t(hostBuf.count))
        }
        else {
            let sin6 = withUnsafeBytes(of: &copy) { unsafe $0.load(as: sockaddr_in6.self) }
            port = UInt16(bigEndian: sin6.sin6_port)
            var addr = sin6.sin6_addr
            _ = unsafe inet_ntop(AF_INET6, &addr, &hostBuf, socklen_t(hostBuf.count))
        }
        let host = hostBuf.withUnsafeBufferPointer { buf in
            let len = buf.firstIndex(of: 0) ?? buf.count
            return String(decoding: buf.prefix(len).map { UInt8(bitPattern: $0) }, as: UTF8.self)
        }
        return TransportAddress(host: host, port: port)
    }
}

/// One server-side portable QUIC v1 connection implementing ``QUICConnection``.
final class PortableQUICServerConnection: QUICConnection, @unchecked Sendable {
    let peer: TransportAddress
    let admissionTicket: AdmissionTicket?
    private let sendDatagram: @Sendable ([UInt8]) throws -> Void
    private let onClose: @Sendable () -> Void
    private let inboundStream: AsyncStream<any QUICStream>
    private let inboundCont: AsyncStream<any QUICStream>.Continuation

    private struct CoreState {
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
        var recovery = QUICLossRecovery()
        var negotiatedALPN: String?
        var handshakeComplete = false
        var yielded = false
        var closed = false
    }

    private let core: Mutex<CoreState>

    var negotiatedApplicationProtocol: String? { core.withLock { $0.negotiatedALPN } }
    var isReady: Bool { core.withLock { $0.handshakeComplete } }

    func markYielded() -> Bool {
        core.withLock { st in
            guard !st.yielded else { return false }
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
        onClose: @escaping @Sendable () -> Void = {}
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
        tlsConfig.quicTransportParameters = QUICTransportParameters(
            originalDestinationConnectionID: clientOriginalDCID,
            initialSourceConnectionID: scid
        )
        .encode()

        let tls = TLSServerConnection(configuration: tlsConfig, identitySelector: identitySelector)
        let (initClient, initServer) = QUICPacketProtection.initialProtectors(
            destinationConnectionID: clientOriginalDCID)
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

    func openStream(direction: QUICStreamDirection) async throws -> any QUICStream {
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
            let box = PortableQUICStream(
                id: sid,
                direction: direction,
                send: { [weak self] id, bytes, fin in
                    guard let self else { throw TransportError.closed }
                    try self.sendStreamData(streamID: id, bytes: bytes, fin: fin)
                },
                reset: { [weak self] id, code in
                    self?.sendResetStream(streamID: id, errorCode: code)
                }
            )
            st.streamBoxes[sid] = box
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
            guard let app = st.appServer else { return nil }
            let pn = st.nextPN[.application] ?? 0
            st.nextPN[.application] = pn + 1
            return try? QUICPacketCodec.encodeShortHeader(
                dcid: st.clientSCID,
                packetNumber: pn,
                keyPhase: st.appServerKeyPhase,
                frames: [
                    .connectionClose(
                        isApplication: true, errorCode: errorCode, frameType: nil, reason: "")
                ],
                protector: app
            )
        }
        if let bye { try? sendDatagram(bye) }
        inboundCont.finish()
        onClose()
    }

    /// Processes an inbound UDP datagram from this peer; returns `true` on the packet that completes the handshake.
    func handleDatagram(_ datagram: [UInt8]) async throws -> Bool {
        let wasComplete = core.withLock { $0.handshakeComplete }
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
                    if !hadHS && core.withLock({ $0.handshakeClient != nil }) {
                        installedNewKeys = true
                    }

                case .handshake(_, _, let pn, let frames):
                    let hadApp = core.withLock { $0.appClient != nil }
                    core.withLock {
                        recordRecvPN(pn, space: .handshake, frames: frames, state: &$0)
                    }
                    try await processFrames(frames, space: .handshake)
                    if !hadApp && core.withLock({ $0.appClient != nil }) { installedNewKeys = true }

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
        return !wasComplete && core.withLock { $0.handshakeComplete }
    }

    private func recordRecvPN(
        _ pn: UInt64, space: QUICPacketSpace, frames: [QUICFrame], state: inout CoreState
    ) {
        if state.hasRecvPN[space] != true || pn > (state.largestRecvPN[space] ?? 0) {
            state.largestRecvPN[space] = pn
            state.hasRecvPN[space] = true
        }
        let ackEliciting = frames.contains {
            switch $0 {
                case .ack, .padding, .connectionClose: false
                default: true
            }
        }
        if ackEliciting { state.ackNeeded[space] = true }
    }

    private func processFrames(_ frames: [QUICFrame], space: QUICPacketSpace) async throws {
        var cryptoChunks: [UInt8] = []
        var newStreams: [PortableQUICStream] = []
        var deliveries: [(PortableQUICStream, [UInt8], Bool)] = []
        var lostToResend: [QUICFrame] = []
        var closeErr: QUICProtocolError?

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
                        lostToResend.append(contentsOf: outcome.lostFrames)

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
                            newStreams.append(box)
                        }
                        var reasm = st.streamReassemblers[sid] ?? QUICByteReassembler()
                        let (ready, reachedFin) = reasm.insert(offset: offset, data: data, fin: fin)
                        st.streamReassemblers[sid] = reasm
                        if !ready.isEmpty || reachedFin {
                            deliveries.append((box, ready, reachedFin))
                        }

                    case .connectionClose(_, let code, _, let reason):
                        closeErr = .connectionClosed(errorCode: code, reason: reason)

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

        if let closeErr {
            await close(errorCode: 0)
            throw closeErr
        }

        for box in newStreams { inboundCont.yield(box) }
        for (box, bytes, fin) in deliveries { box.deliver(bytes, fin: fin) }

        if !lostToResend.isEmpty, space == .application {
            try retransmitApplicationFrames(lostToResend)
        }

        if !cryptoChunks.isEmpty {
            var tlsCopy = core.withLock { $0.tls }
            let events = try await tlsCopy.receiveQUICCrypto(cryptoChunks)
            let flights = tlsCopy.drainQUICHandshakeFlights()
            let outboundPackets: [[UInt8]] = try core.withLock { st in
                st.tls = tlsCopy
                if let hs = tlsCopy.quicHandshakeSecrets, st.handshakeServer == nil {
                    st.handshakeClient = QUICPacketProtection(
                        suite: hs.suite, trafficSecret: hs.client)
                    st.handshakeServer = QUICPacketProtection(
                        suite: hs.suite, trafficSecret: hs.server)
                }
                if let app = tlsCopy.quicApplicationSecrets, st.appServer == nil {
                    let cApp = QUICPacketProtection(suite: app.suite, trafficSecret: app.client)
                    let sApp = QUICPacketProtection(suite: app.suite, trafficSecret: app.server)
                    st.appClient = cApp
                    st.appClientNext = cApp.updatedKeyPhase()
                    st.appServer = sApp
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
                        if let largest = st.largestRecvPN[.initial] {
                            f.append(
                                .ack(
                                    largest: largest, delay: 0, firstRange: largest, extraRanges: []
                                ))
                            st.ackNeeded[.initial] = false
                        }
                        f.append(.crypto(offset: off, data: flight.bytes))
                        out.append(
                            try QUICPacketCodec.encodeInitial(
                                dcid: st.clientSCID,
                                scid: st.serverSCID,
                                packetNumber: pn,
                                frames: f,
                                protector: st.initialServer,
                                minimumDatagramSize: 0
                            )
                        )
                    }
                    else if flight.level == 2, let hsSrv = st.handshakeServer {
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
                                    dcid: st.clientSCID,
                                    scid: st.serverSCID,
                                    packetNumber: pn,
                                    frames: [.crypto(offset: off, data: slice)],
                                    protector: hsSrv
                                )
                            )
                            idx = end
                        }
                    }
                }
                if justCompleted, let app = st.appServer {
                    // RFC 9001 §4.1.2: Server sends HANDSHAKE_DONE in 1-RTT packet once client Finished verifies
                    let pn = st.nextPN[.application] ?? 0
                    st.nextPN[.application] = pn + 1
                    let f: [QUICFrame] = [.handshakeDone]
                    if let largest = st.largestRecvPN[.handshake], let hsSrv = st.handshakeServer {
                        let hsPN = st.nextPN[.handshake] ?? 0
                        st.nextPN[.handshake] = hsPN + 1
                        st.ackNeeded[.handshake] = false
                        out.append(
                            try QUICPacketCodec.encodeHandshake(
                                dcid: st.clientSCID,
                                scid: st.serverSCID,
                                packetNumber: hsPN,
                                frames: [
                                    .ack(
                                        largest: largest, delay: 0, firstRange: largest,
                                        extraRanges: [])
                                ],
                                protector: hsSrv
                            )
                        )
                    }
                    out.append(
                        try QUICPacketCodec.encodeShortHeader(
                            dcid: st.clientSCID,
                            packetNumber: pn,
                            keyPhase: st.appServerKeyPhase,
                            frames: f,
                            protector: app
                        )
                    )
                }
                return out
            }
            for pkt in outboundPackets { try sendDatagram(pkt) }
        }
    }

    private func sendStreamData(streamID: QUICStreamID, bytes: [UInt8], fin: Bool) throws {
        let maxChunk = 1_150
        var idx = 0
        repeat {
            let end = min(idx + maxChunk, bytes.count)
            let chunk = idx < end ? Array(bytes[idx ..< end]) : []
            let isLast = end == bytes.count
            let pkt: [UInt8] = try core.withLock { st in
                guard !st.closed, let app = st.appServer else { throw TransportError.closed }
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
                    dcid: st.clientSCID,
                    packetNumber: pn,
                    keyPhase: st.appServerKeyPhase,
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
            try sendDatagram(pkt)
            idx = end
        } while idx < bytes.count
    }

    private func retransmitApplicationFrames(_ frames: [QUICFrame]) throws {
        for frame in frames {
            let pkt: [UInt8]? = try core.withLock { st in
                guard !st.closed, let app = st.appServer else { return nil }
                let pn = st.nextPN[.application] ?? 0
                st.nextPN[.application] = pn + 1
                let encoded = try QUICPacketCodec.encodeShortHeader(
                    dcid: st.clientSCID,
                    packetNumber: pn,
                    keyPhase: st.appServerKeyPhase,
                    frames: [frame],
                    protector: app
                )
                st.recovery.onPacketSent(
                    space: .application,
                    packetNumber: pn,
                    bytes: encoded.count,
                    ackEliciting: true,
                    frames: [frame]
                )
                return encoded
            }
            if let pkt { try sendDatagram(pkt) }
        }
    }

    private func sendResetStream(streamID: QUICStreamID, errorCode: UInt64) {
        let pkt: [UInt8]? = core.withLock { st in
            guard !st.closed, let app = st.appServer else { return nil }
            let finalSize = st.streamSendOffset[streamID] ?? 0
            let pn = st.nextPN[.application] ?? 0
            st.nextPN[.application] = pn + 1
            return try? QUICPacketCodec.encodeShortHeader(
                dcid: st.clientSCID,
                packetNumber: pn,
                keyPhase: st.appServerKeyPhase,
                frames: [
                    .resetStream(
                        streamID: streamID.rawValue, errorCode: errorCode, finalSize: finalSize)
                ],
                protector: app
            )
        }
        if let pkt { try? sendDatagram(pkt) }
    }

    private func flushAcks() throws {
        let pkt: [UInt8]? = try core.withLock { st in
            guard st.ackNeeded[.application] == true,
                let app = st.appServer,
                let largest = st.largestRecvPN[.application]
            else { return nil }
            st.ackNeeded[.application] = false
            let pn = st.nextPN[.application] ?? 0
            st.nextPN[.application] = pn + 1
            return try QUICPacketCodec.encodeShortHeader(
                dcid: st.clientSCID,
                packetNumber: pn,
                keyPhase: st.appServerKeyPhase,
                frames: [.ack(largest: largest, delay: 0, firstRange: 0, extraRanges: [])],
                protector: app
            )
        }
        if let pkt { try sendDatagram(pkt) }
    }
}

private final class SendableReadSource: @unchecked Sendable {
    private let source: any DispatchSourceRead
    init(_ source: any DispatchSourceRead) { self.source = source }
    func cancel() { source.cancel() }
}
