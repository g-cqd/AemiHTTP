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
internal import HTTPCore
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
public final class PortableQUICServerTransport: QUICServerTransport, Sendable {
    private let host: String
    private let requestedPort: UInt16
    private let identitySelector: any TLSIdentitySelector
    private let alpnProtocols: [String]
    private let idleTimeout: Duration
    private let handshakeTimeout: Duration

    private struct PeerKey: Hashable, Sendable {
        let addrBytes: [UInt8]
    }

    private struct State {
        var fd: Int32 = -1
        /// Every send and receive on ``fd`` goes through the gate; ``shutdown()`` seals it before
        /// the number is released, so no session or timer writes into a socket that reused it.
        var gate: DescriptorGate?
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
    public var boundPort: UInt16 { state.withLock(\.boundPort) }
    /// How many sessions the listener holds, handshakes in progress included.
    public var activeSessionCount: Int { state.withLock(\.sessions.count) }
    /// Bound UDP endpoint metadata once started.
    public var boundEndpoint: BindEndpoint? { state.withLock(\.boundEndpoint) }

    /// Creates a portable QUIC v1 server listener on `host:port` serving `identity`.
    ///
    /// It negotiates `alpnProtocols` (default `["h3"]`). A session idle for `idleTimeout` (RFC 9000
    /// §10.1), or whose handshake is not done within `handshakeTimeout`, is discarded.
    public convenience init(
        host: String = "127.0.0.1",
        port: UInt16 = 0,
        identity: any TLSIdentityProvider,
        alpnProtocols: [String] = ["h3"],
        idleTimeout: Duration = .seconds(30),
        handshakeTimeout: Duration = .seconds(10)
    ) {
        self.init(
            host: host,
            port: port,
            identitySelector: TLSIdentityCatalog(defaultIdentity: identity),
            alpnProtocols: alpnProtocols,
            idleTimeout: idleTimeout,
            handshakeTimeout: handshakeTimeout
        )
    }

    /// Creates a portable QUIC v1 server listener with SNI-selecting `identitySelector`.
    ///
    /// Timeouts are as for ``init(host:port:identity:alpnProtocols:idleTimeout:handshakeTimeout:)``.
    public init(
        host: String = "127.0.0.1",
        port: UInt16 = 0,
        identitySelector: any TLSIdentitySelector,
        alpnProtocols: [String] = ["h3"],
        idleTimeout: Duration = .seconds(30),
        handshakeTimeout: Duration = .seconds(10)
    ) {
        self.host = host
        self.requestedPort = port
        self.identitySelector = identitySelector
        self.alpnProtocols = alpnProtocols
        self.idleTimeout = idleTimeout
        self.handshakeTimeout = handshakeTimeout
    }

    /// Binds the UDP socket and begins accepting QUIC v1 connections.
    public func start(  // swiftlint:disable:this cyclomatic_complexity
        admission: ConnectionAdmission?
    ) async throws -> AsyncStream<any QUICConnection> {
        let (fd, actualPort) = try Self.bindUDPSocket(host: host, port: requestedPort)
        let (stream, continuation) = AsyncStream<any QUICConnection>.makeStream()
        let endpoint = BindEndpoint(
            address: host, family: host.contains(":") ? .ipv6 : .ipv4, port: actualPort
        )

        let gate = DescriptorGate(fd)
        state.withLock { st in
            st.fd = fd
            st.gate = gate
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
                let received = gate.withOpen { fd in
                    Self.receiveDatagram(fd, into: &buf, from: &storage, length: &addrLen)
                }
                guard let n = received, n > 0 else { break }
                let dgram = Array(buf.prefix(n))
                let peerBytes: [UInt8] = withUnsafeBytes(of: &storage) {
                    unsafe Array($0.prefix(Int(addrLen)))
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
        let box = PortableQUICReadSource(source)
        let cancelSource: @Sendable () -> Void = { box.cancel() }
        state.withLock { $0.cancelReadSource = cancelSource }

        // swiftlint:disable:next closure_body_length
        let task = Task { [weak self] in
            for await (dgram, peerBytes, peerAddr) in dgramStream {
                guard let self else {
                    return
                }
                if state.withLock(\.closed) {
                    return
                }
                let key = PeerKey(addrBytes: peerBytes)

                let existingSession = state.withLock { $0.sessions[key] }
                let session: PortableQUICServerConnection
                let isNew: Bool
                if let existingSession {
                    session = existingSession
                    isNew = false
                }
                else {
                    guard let (clientDCID, peerConnectionID) = Self.acceptableNewInitial(dgram)
                    else {
                        continue
                    }

                    // Enforce admission BEFORE allocating TLS/QUIC state (CWE-400 / audit F8).
                    let ticket: AdmissionTicket?
                    switch admission?.admit(host: peerAddr.host) {
                        case .rejectedTotal, .rejectedHost:
                            // RFC 9000 §5.2.2: tell the client, so it fails at once instead of
                            // waiting out its handshake deadline. The answer is smaller than the
                            // ≥ 1,200-byte Initial it answers, so it amplifies nothing (§8.1).
                            let refusal = Self.refusal(
                                clientDCID: clientDCID,
                                peerConnectionID: peerConnectionID
                            )
                            if let refusal {
                                _ = try? gate.withOpen { fd in
                                    try Self.sendUDP(fd: fd, bytes: refusal, to: peerBytes)
                                }
                            }
                            continue
                        case .admitted(let charged, _):
                            ticket = charged
                        case nil:
                            ticket = nil
                    }

                    let sendToPeer: @Sendable ([UInt8]) throws -> Void = { bytes in
                        let sent: Void? = try gate.withOpen { fd in
                            try Self.sendUDP(fd: fd, bytes: bytes, to: peerBytes)
                        }
                        guard sent != nil else {
                            throw TransportError.closed
                        }
                    }
                    let conn = PortableQUICServerConnection(
                        peer: peerAddr,
                        clientOriginalDCID: clientDCID,
                        peerConnectionID: peerConnectionID,
                        identitySelector: identitySelector,
                        alpnProtocols: alpnProtocols,
                        admissionTicket: ticket,
                        idleTimeout: idleTimeout,
                        handshakeTimeout: handshakeTimeout,
                        sendDatagram: sendToPeer
                    ) { [weak self] in
                        self?.state.withLock { _ = $0.sessions.removeValue(forKey: key) }
                    }
                    state.withLock { st in
                        st.sessions[key] = conn
                    }
                    conn.startIdleTimer()
                    session = conn
                    isNew = true
                }

                do {
                    let outcome = try await session.handleDatagram(dgram)
                    // A first datagram that authenticates nothing is noise: keep no state for it.
                    if isNew, !outcome.authenticated {
                        await session.close(errorCode: 0)
                        state.withLock { _ = $0.sessions.removeValue(forKey: key) }
                        continue
                    }
                    if outcome.becameReady || (isNew && session.isReady) {
                        if session.markYielded() {
                            state.withLock(\.continuation)?.yield(session)
                        }
                    }
                }
                catch {
                    await session.close(after: error)
                    state.withLock { _ = $0.sessions.removeValue(forKey: key) }
                }
            }
        }
        state.withLock { $0.loopTask = task }
        return stream
    }

    /// The connection IDs of a datagram that may open a session, or `nil` to ignore it.
    ///
    /// Only a QUIC v1 Initial in a datagram of at least 1,200 bytes (RFC 9000 §14.1), with a
    /// destination ID of 8 to 20 bytes (§7.2) and a source ID of at most 20 (§17.2), opens one.
    static func acceptableNewInitial(_ datagram: [UInt8]) -> (dcid: [UInt8], scid: [UInt8])? {
        guard datagram.count >= 1_200, datagram[0] & 0xF0 == 0xC0,
            datagram[1 ..< 5].elementsEqual([0, 0, 0, 1])
        else {
            return nil
        }
        let dcidLength = Int(datagram[5])
        guard (8 ... 20).contains(dcidLength) else {
            return nil
        }
        let scidLength = Int(datagram[6 + dcidLength])
        guard scidLength <= 20 else {
            return nil
        }
        let dcid = Array(datagram[6 ..< 6 + dcidLength])
        let scidStart = 7 + dcidLength
        return (dcid, Array(datagram[scidStart ..< scidStart + scidLength]))
    }

    /// Stops accepting datagrams and closes the bound UDP socket and active sessions.
    public func shutdown() async {
        let (fd, cancelSource, sessions, cont, task) = state.withLock {
            st -> (
                Int32, (@Sendable () -> Void)?, [PortableQUICServerConnection],
                AsyncStream<any QUICConnection>.Continuation?, Task<Void, Never>?
            ) in
            st.closed = true
            // Seal first: from here no session or timer reaches the number, which the read
            // source's cancel handler (or the branch below) releases only afterwards.
            _ = st.gate?.seal()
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

    deinit {
        // Cleanup is driven explicitly by close/shutdown.
    }
}
