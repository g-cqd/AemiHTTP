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
#elseif canImport(Musl)
    internal import Musl
#endif

extension PortableQUICClientConnection {
    // MARK: - Inbound Datagram Processing

    func startReadSource() {
        let sockFD = fd
        let gate = self.gate
        let queue = inboundQueue
        let ioQueue = DispatchQueue(label: "aemi.quic.client.udp", qos: .userInitiated)
        let source = DispatchSource.makeReadSource(fileDescriptor: sockFD, queue: ioQueue)
        // Reused across dispatch events on the serial `ioQueue` — avoids a 64 KiB alloc per event.
        var buf = [UInt8](repeating: 0, count: 65_536)
        source.setEventHandler {
            var batch: [[UInt8]] = []
            batch.reserveCapacity(64)
            while batch.count < 64 {
                let n =
                    gate.withOpen { fd in
                        buf.withUnsafeMutableBytes { raw -> Int in
                            guard let base = raw.baseAddress else {
                                return -1
                            }
                            #if canImport(Darwin)
                                return unsafe Darwin.recv(fd, base, raw.count, 0)
                            #elseif canImport(Glibc)
                                return unsafe Glibc.recv(fd, base, raw.count, 0)
                            #elseif canImport(Musl)
                                return unsafe Musl.recv(fd, base, raw.count, 0)
                            #endif
                        }
                    } ?? -1
                guard n > 0 else { break }
                batch.append(Array(buf.prefix(n)))
            }
            if !batch.isEmpty {
                queue.enqueue(batch)
            }
        }
        source.setCancelHandler { [releaseDescriptor] in
            queue.finish()
            releaseDescriptor(sockFD)
        }
        source.resume()
        let box = PortableQUICReadSource(source)
        let cancelSource: @Sendable () -> Void = { box.cancel() }
        cancelReadSource.withLock { $0 = cancelSource }
    }

    func startBackgroundReceiveLoop(
        onHandshakeComplete: @escaping @Sendable () -> Void,
        onFailure: @escaping @Sendable (any Error) -> Void
    ) {
        let queue = inboundQueue
        let task = Task { [weak self] in
            var signaledReady = false
            while let batch = await queue.nextBatch() {
                guard let self else {
                    return
                }
                if core.withLock(\.closed) {
                    return
                }
                do {
                    if !(try await processApplicationBatch(batch)) {
                        var anyAuthenticated = false
                        for dgram in batch where try await handleIncomingDatagram(dgram) {
                            anyAuthenticated = true
                        }
                        // RFC 9000 §10.1 & §13.2: restart idle timer and flush ACKs/credit once
                        // per socket-drain batch instead of once per 1,200-byte datagram.
                        noteActivity(authenticated: anyAuthenticated)
                        try flushControlFrames()
                    }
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
    func handleIncomingDatagram(_ datagram: [UInt8]) async throws -> Bool {
        // Decode packets iteratively so if an Initial packet installs Handshake keys, a coalesced
        // Handshake packet in the same datagram can be decrypted on a second pass!
        let decoded = try decodeDatagram(datagram)
        var installedNewKeys = false
        for pkt in decoded {
            switch pkt {
                case .retry(_, let scid, let token, let rawRetry):
                    // RFC 9001 §5.8: verify Retry Integrity Tag against original DCID, then switch DCID & resend
                    // ClientHello with token
                    let resend: [[UInt8]]? = core.withLock { st in
                        guard !st.handledRetry,
                            QUICPacketProtection.verifyRetryPacket(
                                rawRetry, originalDestinationConnectionID: st.originalDCID
                            )
                        else { return nil }
                        st.handledRetry = true
                        st.acceptedRetrySourceConnectionID = scid
                        st.peerConnectionID = scid
                        st.initialToken = token
                        let (ic, isrv) = QUICPacketProtection.initialProtectors(
                            destinationConnectionID: scid
                        )
                        st.initialSend = ic
                        st.initialReceive = isrv
                        // RFC 9002 §6.3: a Retry resets loss recovery for the Initial packets.
                        st.transport.recovery.discardSpace(.initial)
                        // The ClientHello is sent again from its start, in as many Initial
                        // packets as it takes (RFC 9000 §17.2.5.2).
                        st.transport.cryptoSendOffset[.initial] = 0
                        return st.sealCryptoFlights(
                            [(level: 0, bytes: st.initialClientHelloBytes)],
                            clientInitialPadding: QUICPacketCodec.minimumInitialDatagramSize
                        )
                    }
                    if let resend, !resend.isEmpty {
                        for packet in resend { try transmit(packet) }
                        scheduleLossDetection()
                    }

                case .initial(_, let scid, _, let pn, let frames):
                    let hadHS = core.withLock { $0.handshakeReceive != nil }
                    let fresh = core.withLock { st in
                        if !scid.isEmpty { st.peerConnectionID = scid }
                        return st.recordReceived(pn, in: .initial, frames: frames)
                    }
                    if fresh { try await processFrames(frames, space: .initial) }
                    if !hadHS, core.withLock({ $0.handshakeReceive != nil }) {
                        installedNewKeys = true
                    }

                case .handshake(_, _, let pn, let frames):
                    let hadApp = core.withLock { $0.applicationReceive != nil }
                    try await processIfFresh(pn, in: .handshake, frames: frames)
                    if !hadApp, core.withLock({ $0.applicationReceive != nil }) {
                        installedNewKeys = true
                    }

                case .shortHeader(let pn, let keyPhase, let frames):
                    core.withLock { st in
                        if keyPhase != st.receiveKeyPhase, let nextS = st.applicationReceiveNext {
                            st.applicationReceive = nextS
                            st.applicationReceiveNext = nextS.updatedKeyPhase()
                            st.receiveKeyPhase = keyPhase
                            if let curC = st.applicationSend {
                                st.applicationSend = curC.updatedKeyPhase()
                                st.sendKeyPhase.toggle()
                            }
                        }
                    }
                    try await processIfFresh(pn, in: .application, frames: frames)
            }
        }

        // If decoding Initial installed Handshake keys (or Handshake installed 1-RTT keys), re-decode
        // the same coalesced datagram once so coalesced Handshake/1-RTT packets aren't missed!
        if installedNewKeys {
            let pass2 = try decodeDatagram(datagram, includeInitial: false)
            for pkt in pass2 {
                if case .handshake(_, _, let pn, let frames) = pkt {
                    try await processIfFresh(pn, in: .handshake, frames: frames)
                }
                else if case .shortHeader(let pn, _, let frames) = pkt {
                    try await processIfFresh(pn, in: .application, frames: frames)
                }
            }
        }

        return !decoded.isEmpty
    }
}
