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
    // MARK: - Inbound Datagram Processing

    func startReadSource() {
        let sockFD = fd
        let gate = self.gate
        let cont = inboundDatagramCont
        let ioQueue = DispatchQueue(label: "aemi.quic.client.udp", qos: .userInitiated)
        let source = DispatchSource.makeReadSource(fileDescriptor: sockFD, queue: ioQueue)
        source.setEventHandler {
            var buf = [UInt8](repeating: 0, count: 65_536)
            while true {
                let n =
                    gate.withOpen { fd in
                        buf.withUnsafeMutableBytes { raw -> Int in
                            guard let base = raw.baseAddress else {
                                return -1
                            }
                            #if canImport(Darwin)
                                return unsafe Darwin.recv(fd, base, raw.count, 0)
                            #else
                                return unsafe Glibc.recv(fd, base, raw.count, 0)
                            #endif
                        }
                    } ?? -1
                guard n > 0 else { break }
                cont.yield(Array(buf.prefix(n)))
            }
        }
        source.setCancelHandler { [releaseDescriptor] in
            cont.finish()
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
                st.localConnectionID.count,
                st.initialReceive,
                st.handshakeReceive,
                st.applicationReceive,
                st.transport.largestRecvPN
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
            let snap2 = core.withLock { st in
                (
                    st.localConnectionID.count, st.handshakeReceive, st.applicationReceive,
                    st.transport.largestRecvPN
                )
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
                    try await processIfFresh(pn, in: .handshake, frames: frames)
                }
                else if case .shortHeader(let pn, _, let frames) = pkt {
                    try await processIfFresh(pn, in: .application, frames: frames)
                }
            }
        }

        // RFC 9000 §10.1: an authenticated packet restarts the idle timer.
        noteActivity(authenticated: !decoded.isEmpty)
        // Flush pending ACKs / flow-control updates / TLS Finished flight
        try flushControlFrames()
    }
}
