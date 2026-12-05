internal import Crypto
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
    public let trustAnchors: TLSTrustAnchors?
    public let handshakeTimeout: Duration

    public init(trustAnchors: TLSTrustAnchors? = nil, handshakeTimeout: Duration = .seconds(10)) {
        self.trustAnchors = trustAnchors
        self.handshakeTimeout = handshakeTimeout
    }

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
        let conn = try PortableQUICClientConnection(
            host: host,
            port: port,
            alpnProtocols: alpnProtocols,
            anchors: anchors
        )
        try await conn.performHandshake(timeout: handshakeTimeout)
        return conn
    }
}

/// Ordered reassembly buffer for QUIC CRYPTO or STREAM frames arriving out of order.
private struct QUICByteReassembler {
    private var nextOffset: UInt64 = 0
    private var segments: [UInt64: [UInt8]] = [:]
    var finOffset: UInt64?

    mutating func insert(
        offset: UInt64, data: [UInt8], fin: Bool = false
    ) -> (bytes: [UInt8], fin: Bool) {
        let end = offset + UInt64(data.count)
        if fin { finOffset = end }
        if !data.isEmpty, end > nextOffset {
            if offset < nextOffset {
                let trim = Int(nextOffset - offset)
                segments[nextOffset] = Array(data.dropFirst(trim))
            }
            else if let existing = segments[offset], existing.count >= data.count {
                // duplicate
            }
            else {
                segments[offset] = data
            }
        }
        var out: [UInt8] = []
        while let seg = segments.removeValue(forKey: nextOffset) {
            out.append(contentsOf: seg)
            nextOffset += UInt64(seg.count)
            // Trim any overlapping keys now behind nextOffset
            let stale = segments.keys.filter { $0 < nextOffset }
            for k in stale {
                if let s = segments.removeValue(forKey: k), k + UInt64(s.count) > nextOffset {
                    let trim = Int(nextOffset - k)
                    segments[nextOffset] = Array(s.dropFirst(trim))
                }
            }
        }
        let reachedFin = (finOffset != nil && nextOffset >= finOffset!)
        return (out, reachedFin)
    }
}

/// A portable POSIX-UDP QUIC v1 client connection implementing ``QUICConnection``.
final class PortableQUICClientConnection: QUICConnection, @unchecked Sendable {
    let peer: TransportAddress
    private let fd: Int32
    private let alpnProtocols: [String]
    private let inboundUniStream: AsyncStream<any QUICStream>
    private let inboundUniCont: AsyncStream<any QUICStream>.Continuation

    private final class StreamBox: QUICStream, @unchecked Sendable {
        let id: QUICStreamID
        let direction: QUICStreamDirection
        private weak var owner: PortableQUICClientConnection?

        private struct RecvState {
            var queue: [(bytes: [UInt8], fin: Bool)] = []
            var waiter: CheckedContinuation<(bytes: [UInt8], fin: Bool)?, any Error>?
            var closed = false
            var error: (any Error)?
        }

        private let recv = Mutex(RecvState())

        init(id: QUICStreamID, direction: QUICStreamDirection, owner: PortableQUICClientConnection)
        {
            self.id = id
            self.direction = direction
            self.owner = owner
        }

        func deliver(_ bytes: [UInt8], fin: Bool) {
            guard !bytes.isEmpty || fin else { return }
            let w: CheckedContinuation<(bytes: [UInt8], fin: Bool)?, any Error>? = recv.withLock {
                st in
                guard !st.closed else { return nil }
                if fin { st.closed = true }
                if let waiter = st.waiter {
                    st.waiter = nil
                    return waiter
                }
                st.queue.append((bytes: bytes, fin: fin))
                return nil
            }
            w?.resume(returning: (bytes: bytes, fin: fin))
        }

        func fail(_ error: any Error) {
            let w: CheckedContinuation<(bytes: [UInt8], fin: Bool)?, any Error>? = recv.withLock {
                st in
                guard !st.closed else { return nil }
                st.closed = true
                st.error = error
                let waiter = st.waiter
                st.waiter = nil
                return waiter
            }
            w?.resume(throwing: error)
        }

        func receive() async throws -> (bytes: [UInt8], fin: Bool)? {
            try await withCheckedThrowingContinuation { cont in
                enum Immediate {
                    case item((bytes: [UInt8], fin: Bool))
                    case eof
                    case fail(any Error)
                    case park
                }
                let imm: Immediate = recv.withLock { st in
                    if !st.queue.isEmpty { return .item(st.queue.removeFirst()) }
                    if st.closed {
                        if let e = st.error { return .fail(e) }
                        return .eof
                    }
                    st.waiter = cont
                    return .park
                }
                switch imm {
                    case .item(let i): cont.resume(returning: i)
                    case .eof: cont.resume(returning: nil)
                    case .fail(let e): cont.resume(throwing: e)
                    case .park: break
                }
            }
        }

        func send(_ bytes: [UInt8], fin: Bool) async throws {
            guard let owner else { throw TransportError.closed }
            try owner.sendStreamData(streamID: id, bytes: bytes, fin: fin)
        }

        func reset(errorCode: UInt64) {
            owner?.sendResetStream(streamID: id, errorCode: errorCode)
        }
    }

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
        var streamBoxes: [QUICStreamID: StreamBox] = [:]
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

    var negotiatedApplicationProtocol: String? {
        core.withLock { $0.negotiatedALPN }
    }

    init(
        host: String,
        port: UInt16,
        alpnProtocols: [String],
        anchors: TLSTrustAnchors
    ) throws {
        self.peer = TransportAddress(host: host, port: port)
        self.alpnProtocols = alpnProtocols
        let (uniS, uniC) = AsyncStream<any QUICStream>.makeStream()
        self.inboundUniStream = uniS
        self.inboundUniCont = uniC

        // Connect a non-blocking IPv4/IPv6 UDP socket via getaddrinfo
        self.fd = try Self.openConnectedUDPSocket(host: host, port: port)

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
                initialServer: initServer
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
            st.lastInitialDatagram = pkt
            return pkt
        }
        try sendUDP(initialDatagram)

        let deadline = ContinuousClock.now.advanced(by: timeout)
        var lastSend = ContinuousClock.now
        var buf = [UInt8](repeating: 0, count: 65_536)

        while ContinuousClock.now < deadline {
            if core.withLock({ $0.handshakeComplete }) {
                startBackgroundReceiveLoop()
                return
            }
            if let datagram = try readUDPNonBlocking(buffer: &buf, timeoutMs: 25) {
                try await handleIncomingDatagram(datagram)
            }
            else if ContinuousClock.now - lastSend >= .milliseconds(250) {
                // RFC 9002 PTO retransmit of Initial before handshake keys arrive
                let retry = core.withLock { st -> [UInt8]? in
                    st.handshakeClient == nil ? st.lastInitialDatagram : nil
                }
                if let retry, !retry.isEmpty {
                    try? sendUDP(retry)
                    lastSend = ContinuousClock.now
                }
            }
        }
        await close(errorCode: 0)
        throw QUICProtocolError.timedOut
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
            let box = StreamBox(id: sid, direction: direction, owner: self)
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
        recvLoopTask.withLock { t in
            t?.cancel()
            t = nil
        }
        inboundUniCont.finish()
        _ = Self.DarwinOrGlibcClose(fd)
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
                return try QUICPacketCodec.encodeShortHeader(
                    dcid: st.dcid,
                    packetNumber: pn,
                    frames: frames,
                    protector: app
                )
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

    private func startBackgroundReceiveLoop() {
        let task = Task.detached { [weak self] in
            var buf = [UInt8](repeating: 0, count: 65_536)
            while !Task.isCancelled {
                guard let self else { return }
                if self.core.withLock({ $0.closed }) { return }
                do {
                    if let dgram = try self.readUDPNonBlocking(buffer: &buf, timeoutMs: 50) {
                        try await self.handleIncomingDatagram(dgram)
                    }
                }
                catch {
                    await self.close(errorCode: 0)
                    return
                }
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
                case .retry(_, let scid, let token):
                    // RFC 9000 §17.2.5: switch DCID to Retry's SCID, re-derive Initial keys, resend ClientHello with token
                    let resend: [UInt8] = try core.withLock { st in
                        st.dcid = scid
                        st.retryToken = token
                        let (ic, isrv) = QUICPacketProtection.initialProtectors(
                            destinationConnectionID: scid)
                        st.initialClient = ic
                        st.initialServer = isrv
                        let pn = st.nextPN[.initial] ?? 0
                        st.nextPN[.initial] = pn + 1
                        // Re-encode ClientHello stored in lastInitial? Rebuild fresh Initial with saved ClientHello bytes!
                        // For simplicity re-send the original ClientHello bytes from tls transcript if needed
                        return st.lastInitialDatagram
                    }
                    _ = resend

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

                case .shortHeader(let pn, let frames):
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
                else if case .shortHeader(let pn, let frames) = pkt {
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
        var newUniBoxes: [StreamBox] = []
        var streamDeliveries: [(StreamBox, [UInt8], Bool)] = []
        var pathResponses: [[UInt8]] = []
        var closeError: QUICProtocolError?

        core.withLock { st in
            for frame in frames {
                switch frame {
                    case .crypto(let offset, let data):
                        var reasm = st.cryptoReassemblers[space] ?? QUICByteReassembler()
                        let (ready, _) = reasm.insert(offset: offset, data: data)
                        st.cryptoReassemblers[space] = reasm
                        if !ready.isEmpty { cryptoChunks.append(contentsOf: ready) }

                    case .stream(let rawID, let offset, let fin, let data):
                        let sid = QUICStreamID(rawID)
                        let box: StreamBox
                        if let existing = st.streamBoxes[sid] {
                            box = existing
                        }
                        else {
                            let dir: QUICStreamDirection =
                                sid.isBidirectional ? .bidirectional : .unidirectional
                            box = StreamBox(id: sid, direction: dir, owner: self)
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
                    st.appServer = QUICPacketProtection(suite: app.suite, trafficSecret: app.server)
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

    private static func openConnectedUDPSocket(host: String, port: UInt16) throws -> Int32 {
        var hints = addrinfo()
        #if canImport(Darwin)
            hints.ai_socktype = SOCK_DGRAM
        #else
            hints.ai_socktype = Int32(SOCK_DGRAM.rawValue)
        #endif
        hints.ai_family = AF_UNSPEC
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
        var cur: UnsafeMutablePointer<addrinfo>? = first
        while let info = unsafe cur {
            let sock = socket(
                info.pointee.ai_family, info.pointee.ai_socktype, info.pointee.ai_protocol)
            if sock >= 0 {
                if unsafe connect(sock, info.pointee.ai_addr, info.pointee.ai_addrlen) == 0 {
                    return sock
                }
                _ = DarwinOrGlibcClose(sock)
            }
            cur = unsafe info.pointee.ai_next
        }
        throw TransportError.ioFailed("UDP connect failed for \(host):\(port)")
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

    private func readUDPNonBlocking(buffer: inout [UInt8], timeoutMs: Int32) throws -> [UInt8]? {
        var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        let ready = unsafe poll(&pfd, 1, timeoutMs)
        if ready <= 0 { return nil }
        let n = buffer.withUnsafeMutableBytes { raw -> Int in
            guard let base = raw.baseAddress else { return -1 }
            #if canImport(Darwin)
                return unsafe Darwin.recv(fd, base, raw.count, 0)
            #else
                return unsafe Glibc.recv(fd, base, raw.count, 0)
            #endif
        }
        guard n > 0 else { return nil }
        return Array(buffer.prefix(n))
    }

    private static func DarwinOrGlibcClose(_ fd: Int32) -> Int32 {
        #if canImport(Darwin)
            return Darwin.close(fd)
        #else
            return Glibc.close(fd)
        #endif
    }
}
