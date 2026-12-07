//
//  QUICLossRecovery+Timer.swift
//  HTTPQUIC
//
//  RFC 9002 §6.1.2, §6.2 and Appendix A.8–A.9 (`docs/standards/rfc9002.txt`): the loss detection
//  timer. It fires at the earliest time-threshold loss, else at the probe timeout after the last
//  ack-eliciting packet; without it a lost tail packet is never sent again.
//

extension QUICLossRecovery {
    private static let spaces: [QUICPacketSpace] = [.initial, .handshake, .application]

    /// When the loss detection timer must fire, and why; `nil` when nothing is outstanding.
    ///
    /// 1-RTT probes wait until the handshake is confirmed (Appendix A.8). A client whose address
    /// the server has not yet validated passes `unvalidatedProbeSpace`: with nothing in flight it
    /// still probes there, so a lost server flight cannot deadlock the handshake (§6.2.2.1).
    public func lossDetectionDeadline(
        handshakeConfirmed: Bool,
        unvalidatedProbeSpace: QUICPacketSpace? = nil
    ) -> (deadline: ContinuousClock.Instant, event: QUICLossTimerEvent)? {
        if let loss = earliestLossTime() {
            return (loss.time, .timeThreshold(loss.space))
        }
        var earliest: (deadline: ContinuousClock.Instant, event: QUICLossTimerEvent)?
        for space in Self.spaces where space != .application || handshakeConfirmed {
            guard ackElicitingInFlight[space, default: 0] > 0,
                let last = lastAckElicitingSent[space]
            else {
                continue
            }
            let deadline = last + ptoDuration(for: space)
            if earliest.map({ deadline < $0.deadline }) ?? true {
                earliest = (deadline, .probe(space))
            }
        }
        if earliest == nil, let space = unvalidatedProbeSpace, let last = lastAckElicitingTime {
            return (last + ptoDuration(for: space), .probe(space))
        }
        return earliest
    }

    /// Handles the loss detection timer firing at `now`: what to send, empty when nothing was due.
    ///
    /// A probe timeout probes the expired space first, then every other space with ack-eliciting
    /// data in flight, since the peer may hold keys for only one of them (RFC 9002 §6.2.4).
    public mutating func onLossDetectionTimeout(
        handshakeConfirmed: Bool,
        unvalidatedProbeSpace: QUICPacketSpace? = nil,
        now: ContinuousClock.Instant = .now
    ) -> [QUICLossTimeout] {
        let armed = lossDetectionDeadline(
            handshakeConfirmed: handshakeConfirmed,
            unvalidatedProbeSpace: unvalidatedProbeSpace
        )
        guard let armed, armed.deadline <= now else {
            return []
        }
        switch armed.event {
            case .timeThreshold(let space):
                return [.lost(space, frames: detectTimeLostFrames(space: space, now: now))]
            case .probe(let expired):
                onPTOExpired()
                let others = Self.spaces.filter { space in
                    space != expired && ackElicitingInFlight[space, default: 0] > 0
                        && (space != .application || handshakeConfirmed)
                }
                return ([expired] + others).map { .probe($0, frames: oldestUnackedFrames(in: $0)) }
        }
    }

    /// The earliest recorded `loss_time` across spaces (Appendix A.8 `GetLossTimeAndSpace`).
    private func earliestLossTime() -> (time: ContinuousClock.Instant, space: QUICPacketSpace)? {
        Self.spaces.compactMap { space in lossTime[space].map { ($0, space) } }
            .min { $0.0 < $1.0 }
    }
}
