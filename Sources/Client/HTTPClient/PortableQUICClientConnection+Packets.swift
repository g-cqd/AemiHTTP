internal import AemiRuntime
internal import Crypto
internal import Dispatch
internal import HTTPCore
internal import HTTPQUIC
internal import HTTPTLS
internal import HTTPTransport
internal import Synchronization

#if canImport(Darwin)
    internal import Darwin
#elseif canImport(Glibc)
    internal import Glibc
#endif

extension PortableQUICClientConnection {
    func sendStreamData(streamID: QUICStreamID, bytes: [UInt8], fin: Bool) throws {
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

    func sendResetStream(streamID: QUICStreamID, errorCode: UInt64) {
        let pkt: [UInt8]? = core.withLock { st in
            guard !st.closed, let app = st.appClient else {
                return nil
            }
            let finalSize = st.streamSendOffset[streamID] ?? 0
            let pn = st.nextPN[.application] ?? 0
            st.nextPN[.application] = pn + 1
            return try? QUICPacketCodec.encodeShortHeader(
                dcid: st.dcid,
                packetNumber: pn,
                frames: [
                    .resetStream(
                        streamID: streamID.rawValue, errorCode: errorCode, finalSize: finalSize
                    )
                ],
                protector: app
            )
        }
        if let pkt { try? sendUDP(pkt) }
    }

    // MARK: - Inbound Datagram Processing

    func startReadSource() {
        let sockFD = fd
        let cont = inboundDatagramCont
        let ioQueue = DispatchQueue(label: "aemi.quic.client.udp", qos: .userInitiated)
        let source = DispatchSource.makeReadSource(fileDescriptor: sockFD, queue: ioQueue)
        source.setEventHandler {
            var buf = [UInt8](repeating: 0, count: 65_536)
            while true {
                let n = buf.withUnsafeMutableBytes { raw -> Int in
                    guard let base = raw.baseAddress else {
                        return -1
                    }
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
        let box = PortableQUICClientReadSource(source)
        let cancelSource: @Sendable () -> Void = { box.cancel() }
        cancelReadSource.withLock { $0 = cancelSource }
    }

    func startBackgroundReceiveLoop(
        onHandshakeComplete: @escaping @Sendable () -> Void,
        onFailure: @escaping @Sendable (any Error) -> Void
    ) {
        let stream = inboundDatagrams
        let task = Task { [weak self] in
            var signaledReady = false
            for await dgram in stream {
                guard let self else {
                    return
                }
                if core.withLock(\.closed) {
                    return
                }
                do {
                    try await handleIncomingDatagram(dgram)
                    if !signaledReady, core.withLock(\.handshakeComplete) {
                        signaledReady = true
                        onHandshakeComplete()
                    }
                }
                catch {
                    if !signaledReady { onFailure(error) }
                    await close(errorCode: 0)
                    return
                }
            }
            if !signaledReady {
                onFailure(TransportError.closed)
            }
        }
        recvLoopTask.withLock { $0 = task }
    }

    // swiftlint:disable:next cyclomatic_complexity
    func handleIncomingDatagram(_ datagram: [UInt8]) async throws {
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
                    // RFC 9001 §5.8: verify Retry Integrity Tag against original DCID, then switch DCID & resend
                    // ClientHello with token
                    let resend: [UInt8]? = try core.withLock { st in
                        guard !st.handledRetry,
                            QUICPacketProtection.verifyRetryPacket(
                                rawRetry, originalDestinationConnectionID: st.originalDCID
                            )
                        else { return nil }
                        st.handledRetry = true
                        st.dcid = scid
                        st.retryToken = token
                        let (ic, isrv) = QUICPacketProtection.initialProtectors(
                            destinationConnectionID: scid
                        )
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
                    if !hadHS, core.withLock({ $0.handshakeServer != nil }) {
                        installedNewKeys = true
                    }

                case .handshake(_, _, let pn, let frames):
                    let hadApp = core.withLock { $0.appServer != nil }
                    core.withLock { st in
                        recordRecvPN(pn, space: .handshake, frames: frames, state: &st)
                    }
                    try await processFrames(frames, space: .handshake)
                    if !hadApp, core.withLock({ $0.appServer != nil }) { installedNewKeys = true }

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
}
