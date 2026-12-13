//
//  PortableQUICConnectionCore+Batch.swift
//  HTTPQUIC
//
//  Batched 1-RTT short-header receive path: decrypts a socket-drain batch outside the state lock
//  and applies all frames, stream coalescing, and ACK/credit sealing in one lock acquisition.
//

internal import Contracts
internal import HTTPCore

/// Internal transfer structs for ``PortableQUICConnectionCore/processApplicationBatch(_:)``.
private enum PortableQUICBatchSupport {
    struct KeySnapshot: Sendable {
        let localCIDLength: Int
        let appRecv: QUICPacketProtection
        let appRecvNext: QUICPacketProtection?
        let recvKeyPhase: Bool
        let largestAppPN: UInt64
        let hasReceivedAppPN: Bool
    }

    struct Decoded: Sendable {
        var recv: QUICPacketProtection
        var nextRecv: QUICPacketProtection?
        var keyPhase: Bool
        var keyPhaseUpdates = 0
        var failedCount: UInt64 = 0
        var packets: [(pn: UInt64, frames: [QUICFrame])] = []
    }

    struct Outcome: Sendable {
        var batch = PortableQUICFrameBatch()
        var controlPacket: [UInt8]?
        var ackDeadline: ContinuousClock.Instant?
        var lossDeadline: ContinuousClock.Instant?
        var restartIdle = false
        var hasQueuedSend = false
    }
}

extension PortableQUICConnectionCore {
    /// Fast path for a batch of 1-RTT short-header datagrams: snapshots keys once, decrypts the
    /// entire batch outside the lock, then applies frames, coalesces stream deliveries, and seals
    /// any owed ACK/credit control packet in a single lock acquisition.
    ///
    /// Returns `false` if any datagram is a long-header packet or 1-RTT keys are not installed yet,
    /// leaving the caller to run the general per-datagram path.
    public func processApplicationBatch(_ datagrams: [[UInt8]]) async throws -> Bool {
        guard !datagrams.isEmpty else {
            return true
        }
        guard datagrams.allSatisfy({ ($0.first ?? 0x80) & 0x80 == 0 }) else {
            return false
        }
        guard let decodedBatch = try await decodeApplicationBatch(datagrams) else {
            return false
        }
        let outcome = try await applyApplicationBatch(decodedBatch)
        try await finishApplicationBatch(outcome)
        return true
    }

    private func decodeApplicationBatch(
        _ datagrams: [[UInt8]]
    ) async throws -> PortableQUICBatchSupport.Decoded? {
        let snapshot = withSendState { st -> PortableQUICBatchSupport.KeySnapshot? in
            guard let appRecv = st.applicationReceive else {
                return nil
            }
            return PortableQUICBatchSupport.KeySnapshot(
                localCIDLength: st.localConnectionID.count,
                appRecv: appRecv,
                appRecvNext: st.applicationReceiveNext,
                recvKeyPhase: st.receiveKeyPhase,
                largestAppPN: st.transport.largestRecvPN[.application] ?? 0,
                hasReceivedAppPN: st.transport.largestRecvPN[.application] != nil
            )
        }
        guard let snapshot else {
            return nil
        }

        var result = PortableQUICBatchSupport.Decoded(
            recv: snapshot.appRecv,
            nextRecv: snapshot.appRecvNext,
            keyPhase: snapshot.recvKeyPhase
        )
        var largestPN = snapshot.largestAppPN
        var hasReceived = snapshot.hasReceivedAppPN
        result.packets.reserveCapacity(datagrams.count)
        do {
            for dgram in datagrams {
                guard
                    let pkt = try QUICPacketCodec.decodeShortHeaderDatagram(
                        dgram,
                        localCIDLength: snapshot.localCIDLength,
                        applicationProtector: result.recv,
                        nextApplicationProtector: result.nextRecv,
                        currentKeyPhase: result.keyPhase,
                        largestReceived: largestPN
                    )
                else {
                    result.failedCount &+= 1
                    continue
                }
                let isHigherPN = !hasReceived || pkt.packetNumber > largestPN
                if isHigherPN, pkt.keyPhase != result.keyPhase, let next = result.nextRecv {
                    result.recv = next
                    result.nextRecv = next.updatedKeyPhase()
                    result.keyPhase = pkt.keyPhase
                    result.keyPhaseUpdates += 1
                }
                if !hasReceived || pkt.packetNumber > largestPN {
                    largestPN = pkt.packetNumber
                    hasReceived = true
                }
                if let misplaced = QUICFrame.packetTypeViolation(
                    in: pkt.frames, space: .application
                ) {
                    throw misplaced
                }
                result.packets.append((pkt.packetNumber, pkt.frames))
            }
        }
        catch {
            await close(after: error)
            throw error
        }
        return result
    }

    @Proof(
        .realizes,
        .tla("QUICKeyPhase!GenerationSynchronized"),
        note:
            "advances send keys by exact keyPhaseUpdates count so even multi-update batches stay synchronized"
    )
    @Proof(
        .realizes,
        .tla("QUICKeyPhase!PhaseMatchesGeneration"),
        note: "toggles sendKeyPhase once per generation advance to match recvKeyPhase"
    )
    private static func applyBatchKeyUpdates(
        _ decoded: PortableQUICBatchSupport.Decoded,
        to st: inout SendState
    ) {
        guard decoded.keyPhaseUpdates > 0 else {
            return
        }
        st.applicationReceive = decoded.recv
        st.applicationReceiveNext = decoded.nextRecv
        st.receiveKeyPhase = decoded.keyPhase
        if var curSend = st.applicationSend {
            for _ in 0 ..< decoded.keyPhaseUpdates {
                curSend = curSend.updatedKeyPhase()
                st.sendKeyPhase.toggle()
            }
            st.applicationSend = curSend
            st.transport.applicationPacketsEncrypted = 0
        }
    }

    private func applyApplicationBatch(
        _ decoded: PortableQUICBatchSupport.Decoded
    ) async throws -> PortableQUICBatchSupport.Outcome {
        do {
            return try withSendState {
                st throws(QUICProtocolError) -> PortableQUICBatchSupport.Outcome in
                if decoded.failedCount > 0 {
                    try st.recordDecryptionFailures(decoded.failedCount, suite: decoded.recv.suite)
                }
                Self.applyBatchKeyUpdates(decoded, to: &st)
                var out = PortableQUICBatchSupport.Outcome()
                for entry in decoded.packets
                where st.recordReceived(entry.pn, in: .application, frames: entry.frames) {
                    let sub = try st.applyFrames(
                        entry.frames,
                        space: .application,
                        role: Self.role,
                        makeStream: makeStream
                    )
                    out.batch.merge(sub)
                }
                out.restartIdle = st.noteActivity(authenticated: !decoded.packets.isEmpty)
                out.controlPacket = try st.sealControlPacket()
                out.ackDeadline =
                    st.transport.ackNeeded[.application] == true
                    ? st.transport.ackSchedule.deadline
                    : nil
                out.lossDeadline =
                    st.transport.recovery.lossDetectionDeadline(
                        handshakeConfirmed: st.transport.handshakeConfirmed,
                        unvalidatedProbeSpace: Self.unvalidatedProbeSpace(st)
                    )?
                    .deadline
                out.hasQueuedSend = !st.transport.sendQueue.isEmpty
                return out
            }
        }
        catch {
            await close(after: error)
            throw error
        }
    }

    private func finishApplicationBatch(_ outcome: PortableQUICBatchSupport.Outcome) async throws {
        if outcome.restartIdle { startIdleTimer() }
        if let pkt = outcome.controlPacket { try transmit(pkt) }
        if let ackDeadline = outcome.ackDeadline { timers.ack.arm(at: ackDeadline) }
        if let lossDeadline = outcome.lossDeadline { timers.loss.arm(at: lossDeadline) }
        if outcome.hasQueuedSend { try? flushQueuedStreamData() }
        for delivery in outcome.batch.deliveries where delivery.isNew { announce(delivery.stream) }
        for delivery in outcome.batch.deliveries { delivery.deliver() }
        if !outcome.batch.streamGrants.isEmpty { streamsGranted(outcome.batch.streamGrants) }
        try resend(outcome.batch.lostFrames)
        try answer(outcome.batch.pathChallenges)
        guard !outcome.batch.cryptoData.isEmpty else {
            return
        }
        do {
            try await receiveCrypto(outcome.batch.cryptoData, space: .application)
        }
        catch {
            await close(after: error)
            throw error
        }
        scheduleLossDetection()
    }
}
