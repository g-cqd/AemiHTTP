//
//  QUICLossRecovery.swift
//  HTTPQUIC
//
//  RFC 9002 — QUIC Loss Detection and NewReno Congestion Control:
//    • §5 RTT estimation (`smoothedRTT`, `rttVar`, `minRTT`, `latestRTT`, `kInitialRtt = 333ms`).
//    • §6.1 Packet-threshold (`kPacketThreshold = 3`) and time-threshold (`9/8 * max(smoothedRTT, latestRTT)`) loss
// detection.
//    • §6.2 Probe Timeout (PTO) calculation with exponential backoff (`2^ptoCount`).
//    • §7 NewReno congestion controller (slow start, recovery, congestion avoidance, `bytesInFlight`,
// `congestionWindow`).
//

/// RFC 9002 Loss Detection and NewReno Congestion Controller (pure sans-I/O state machine).
public struct QUICLossRecovery: Sendable {
    /// RFC 9002 §6.1.1 packet reordering threshold (`3`).
    public static let kPacketThreshold: UInt64 = 3
    /// RFC 9002 §6.1.2 timer granularity (`1 ms`).
    public static let kGranularity: Duration = .milliseconds(1)
    /// RFC 9002 §6.2.2 initial RTT estimate (`333 ms`).
    public static let kInitialRTT: Duration = .milliseconds(333)
    /// RFC 9002 §7.2 maximum datagram size (`1200` bytes).
    public static let maxDatagramSize = 1_200

    /// Smoothed round-trip time estimate.
    public private(set) var smoothedRTT: Duration = kInitialRTT
    /// Round-trip time variance estimate.
    public private(set) var rttVar: Duration = .milliseconds(166)
    /// Most recently sampled round-trip time.
    public private(set) var latestRTT: Duration = kInitialRTT
    /// Minimum observed round-trip time across the connection.
    public private(set) var minRTT: Duration?
    /// Consecutive Probe Timeout expirations since last acknowledged data.
    public private(set) var ptoCount: Int = 0
    /// The peer's advertised `max_ack_delay` once its transport parameters arrive; 25 ms (the
    /// RFC 9000 §18.2 default) until then.
    public private(set) var maxAckDelay: Duration

    /// Minimum congestion window (`2 * maxDatagramSize`).
    public let minimumWindow: Int
    /// Current NewReno congestion window in bytes.
    public private(set) var congestionWindow: Int
    /// NewReno slow-start threshold in bytes.
    public private(set) var ssthresh = Int.max
    /// Total ack-eliciting bytes currently in flight.
    public private(set) var bytesInFlight: Int = 0
    private var congestionRecoveryStartTime: ContinuousClock.Instant?

    private(set) var sentPackets: [QUICPacketSpace: [UInt64: QUICSentPacket]] = [:]
    private(set) var largestAcked: [QUICPacketSpace: UInt64] = [:]
    /// When the last ack-eliciting packet was sent in any space, kept after it is acknowledged.
    private(set) var lastAckElicitingTime: ContinuousClock.Instant?
    /// RFC 9002 A.3 `time_of_last_ack_eliciting_packet`, per space; reset only when discarded.
    private(set) var lastAckElicitingSent: [QUICPacketSpace: ContinuousClock.Instant] = [:]
    /// Ack-eliciting packets in flight per space, so the timer needs no scan.
    private(set) var ackElicitingInFlight: [QUICPacketSpace: Int] = [:]
    /// RFC 9002 A.3 `loss_time`, per space: when the next packet becomes lost by time.
    private(set) var lossTime: [QUICPacketSpace: ContinuousClock.Instant] = [:]

    /// Creates a fresh RFC 9002 loss-recovery and congestion-control state machine.
    public init(maxAckDelay: Duration = .milliseconds(25)) {
        self.maxAckDelay = maxAckDelay
        let minW = 2 * Self.maxDatagramSize
        self.minimumWindow = minW
        self.congestionWindow = min(10 * Self.maxDatagramSize, max(14_720, minW))
    }

    /// Adopts the max_ack_delay the peer advertised (RFC 9000 §18.2): the probe timeout and the RTT
    /// adjustment account for how long *the peer* may delay its ACKs (RFC 9002 §5.3, §6.2.1).
    public mutating func adoptPeerMaxAckDelay(_ delay: Duration) {
        maxAckDelay = delay
    }

    /// Whether the NewReno congestion window allows sending `bytes` right now (RFC 9002 §7).
    public func canSend(bytes: Int) -> Bool {
        bytesInFlight + bytes <= congestionWindow
    }

    /// Records a sent packet (RFC 9002 §A.5).
    public mutating func onPacketSent(
        space: QUICPacketSpace,
        packetNumber: UInt64,
        bytes: Int,
        ackEliciting: Bool,
        frames: [QUICFrame],
        now: ContinuousClock.Instant = .now
    ) {
        let pkt = QUICSentPacket(
            packetNumber: packetNumber,
            timeSent: now,
            sentBytes: bytes,
            ackEliciting: ackEliciting,
            frames: frames
        )
        sentPackets[space, default: [:]][packetNumber] = pkt
        if ackEliciting {
            bytesInFlight += bytes
            lastAckElicitingTime = now
            lastAckElicitingSent[space] = now
            ackElicitingInFlight[space, default: 0] += 1
        }
    }

    /// The most ACK ranges processed from one frame; the rest are ignored, as if not yet acked.
    public static let maximumAckRanges = 256

    /// The peer's ACK Delay field as a duration: `field × 2^exponent` microseconds (RFC 9000 §19.3),
    /// saturating rather than overflowing for hostile values.
    public static func ackDelay(field: UInt64, exponent: UInt64) -> Duration {
        let shift = min(exponent, 20)
        let microseconds = field > (UInt64(Int64.max) >> shift) ? UInt64(Int64.max) : field << shift
        return .microseconds(Int64(clamping: microseconds))
    }

    /// Decodes an ACK frame's ranges, highest first, rejecting what RFC 9000 §19.3.1 forbids.
    static func ackRanges(
        largest: UInt64,
        firstRange: UInt64,
        extraRanges: [QUICACKRange]
    ) throws(QUICProtocolError) -> [ClosedRange<UInt64>] {
        guard firstRange <= largest else {
            throw .transport(.frameEncoding, "ACK range below packet 0")
        }
        var ranges = [largest - firstRange ... largest]
        var smallest = largest - firstRange
        for extra in extraRanges.prefix(maximumAckRanges - 1) {
            let (gapped, overflow) = extra.gap.addingReportingOverflow(2)
            guard !overflow, smallest >= gapped, smallest - gapped >= extra.length else {
                throw .transport(.frameEncoding, "ACK range below packet 0")
            }
            let high = smallest - gapped
            smallest = high - extra.length
            ranges.append(smallest ... high)
        }
        return ranges
    }

    /// Processes a peer's ACK frame after checking it (RFC 9000 §13.1, §19.3).
    ///
    /// `sentUpTo` is the next packet number this endpoint would send in `space`: acknowledging that
    /// or anything higher is a PROTOCOL_VIOLATION. Work is linear in ranges plus packets in flight.
    public mutating func validatedAck(
        space: QUICPacketSpace,
        largest: UInt64,
        delay: Duration,
        firstRange: UInt64,
        extraRanges: [QUICACKRange],
        sentUpTo: UInt64,
        now: ContinuousClock.Instant = .now
    ) throws(QUICProtocolError) -> QUICAckOutcome {
        guard largest < sentUpTo else {
            throw .transport(.protocolViolation, "ACK of an unsent packet")
        }
        let ranges = try Self.ackRanges(
            largest: largest,
            firstRange: firstRange,
            extraRanges: extraRanges
        )
        return acknowledge(ranges, space: space, largest: largest, delay: delay, now: now)
    }

    /// Removes the packets in `ranges` (highest first) from flight, then updates RTT and congestion.
    ///
    /// One merge-walk over both sorted sequences, so a frame costs its ranges plus packets in
    /// flight, not their product. Loss detection follows.
    private mutating func acknowledge(
        _ ranges: [ClosedRange<UInt64>],
        space: QUICPacketSpace,
        largest incomingLargest: UInt64,
        delay: Duration,
        now: ContinuousClock.Instant
    ) -> QUICAckOutcome {
        largestAcked[space] = max(largestAcked[space] ?? incomingLargest, incomingLargest)
        var newlyAcked: [QUICSentPacket] = []
        if var table = sentPackets[space], !table.isEmpty {
            let inFlight = table.keys.sorted(by: >)
            var rangeIndex = 0
            for number in inFlight {
                while rangeIndex < ranges.count, ranges[rangeIndex].lowerBound > number {
                    rangeIndex += 1
                }
                guard rangeIndex < ranges.count else {
                    break
                }
                if ranges[rangeIndex].contains(number),
                    let packet = table.removeValue(forKey: number)
                {
                    newlyAcked.append(packet)
                }
            }
            sentPackets[space] = table
        }
        guard !newlyAcked.isEmpty else {
            return QUICAckOutcome(lostFrames: [], newlyAckedBytes: 0)
        }
        ptoCount = 0

        // Update RTT if largestAcked was newly acknowledged and ack-eliciting (RFC 9002 §5.1)
        if let largestPkt = newlyAcked.first(where: {
            $0.packetNumber == incomingLargest && $0.ackEliciting
        }) {
            let sample = now - largestPkt.timeSent
            if sample > .zero {
                updateRTT(latest: sample, ackDelay: delay)
            }
        }

        var ackedBytes = 0
        for pkt in newlyAcked where pkt.ackEliciting {
            bytesInFlight = max(0, bytesInFlight - pkt.sentBytes)
            ackElicitingInFlight[space, default: 1] -= 1
            ackedBytes += pkt.sentBytes
            onPacketAckedCongestion(pkt)
        }

        let lost = detectLostPackets(space: space, now: now)
        if !lost.isEmpty {
            onCongestionEvent(sentTime: lost.map(\.timeSent).max() ?? now, now: now)
        }
        let retransmittable = lost.flatMap(\.frames).filter(Self.isRetransmittable)
        return QUICAckOutcome(lostFrames: retransmittable, newlyAckedBytes: ackedBytes)
    }

    /// Detects packets lost solely by time threshold (for example, from a periodic timer tick, RFC 9002 §6.1.2).
    public mutating func detectTimeLostFrames(
        space: QUICPacketSpace,
        now: ContinuousClock.Instant = .now
    ) -> [QUICFrame] {
        let lost = detectLostPackets(space: space, now: now)
        if !lost.isEmpty {
            onCongestionEvent(sentTime: lost.map(\.timeSent).max() ?? now, now: now)
        }
        return lost.flatMap(\.frames).filter(Self.isRetransmittable)
    }

    /// The packet numbers of `space` still in flight, ascending.
    public func inFlightPacketNumbers(space: QUICPacketSpace) -> [UInt64] {
        (sentPackets[space] ?? [:]).keys.sorted()
    }

    /// The current probe timeout for `space`: `smoothedRTT + max(4 × rttVar, kGranularity)`, plus
    /// `max_ack_delay` for 1-RTT only, scaled by `2^ptoCount` (RFC 9002 §6.2.1).
    public func ptoDuration(for space: QUICPacketSpace) -> Duration {
        let ackDelay = space == .application ? maxAckDelay : .zero
        let base = smoothedRTT + max(rttVar * 4, Self.kGranularity) + ackDelay
        return base * (1 << min(ptoCount, 6))
    }

    /// The time-threshold loss delay: 9/8 of the larger of the latest and smoothed RTT (§6.1.2).
    var lossDelay: Duration {
        max(max(latestRTT, smoothedRTT) * 9 / 8, Self.kGranularity)
    }

    /// Increments the PTO backoff counter after a probe fires (RFC 9002 §6.2.1).
    public mutating func onPTOExpired() {
        ptoCount += 1
    }

    /// Drops tracking for a discarded number space (for example, Initial once Handshake completes, RFC 9002 §A.11).
    public mutating func discardSpace(_ space: QUICPacketSpace) {
        if let dropped = sentPackets.removeValue(forKey: space) {
            for pkt in dropped.values where pkt.ackEliciting {
                bytesInFlight = max(0, bytesInFlight - pkt.sentBytes)
            }
        }
        largestAcked.removeValue(forKey: space)
        ackElicitingInFlight[space] = nil
        lastAckElicitingSent[space] = nil
        lossTime[space] = nil
    }

    /// Returns any oldest unacknowledged retransmittable frames in `space` for a PTO probe packet.
    public func oldestUnackedFrames(in space: QUICPacketSpace) -> [QUICFrame] {
        guard let table = sentPackets[space],
            let oldest = table.values.filter(\.ackEliciting)
                .min(by: { $0.packetNumber < $1.packetNumber })
        else { return [] }
        return oldest.frames.filter(Self.isRetransmittable)
    }

    // MARK: - Private RFC 9002 mechanics

    private mutating func updateRTT(latest: Duration, ackDelay: Duration) {
        latestRTT = latest
        guard let currentMin = minRTT else {
            minRTT = latest
            smoothedRTT = latest
            rttVar = latest / 2
            return
        }
        if latest < currentMin { minRTT = latest }
        var adjusted = latest
        let clampedDelay = min(ackDelay, maxAckDelay)
        if let m = minRTT, latest >= m + clampedDelay {
            adjusted = latest - clampedDelay
        }
        let diff = smoothedRTT > adjusted ? (smoothedRTT - adjusted) : (adjusted - smoothedRTT)
        rttVar = (rttVar * 3 + diff) / 4
        smoothedRTT = (smoothedRTT * 7 + adjusted) / 8
    }

    /// Removes the packets of `space` that are lost by packet or time threshold, and records
    /// when the next one would be lost by time (RFC 9002 §6.1, Appendix A.10).
    private mutating func detectLostPackets(
        space: QUICPacketSpace,
        now: ContinuousClock.Instant
    ) -> [QUICSentPacket] {
        lossTime[space] = nil
        guard let largest = largestAcked[space], var table = sentPackets[space], !table.isEmpty
        else {
            return []
        }
        let lostSentBefore = now - lossDelay
        var lost: [QUICSentPacket] = []
        for (pn, pkt) in table where pn < largest {
            if largest - pn >= Self.kPacketThreshold || pkt.timeSent <= lostSentBefore {
                lost.append(pkt)
                table.removeValue(forKey: pn)
                if pkt.ackEliciting {
                    bytesInFlight = max(0, bytesInFlight - pkt.sentBytes)
                    ackElicitingInFlight[space, default: 1] -= 1
                }
            }
            else {
                let becomesLost = pkt.timeSent + lossDelay
                lossTime[space] = min(lossTime[space] ?? becomesLost, becomesLost)
            }
        }
        sentPackets[space] = table
        return lost.sorted { $0.packetNumber < $1.packetNumber }
    }

    private mutating func onPacketAckedCongestion(_ pkt: QUICSentPacket) {
        if let start = congestionRecoveryStartTime, pkt.timeSent <= start {
            return  // In recovery period (RFC 9002 §7.3.2)
        }
        if congestionWindow < ssthresh {
            // Slow start
            congestionWindow += pkt.sentBytes
        }
        else {
            // Congestion avoidance
            congestionWindow += max(
                1, (Self.maxDatagramSize * pkt.sentBytes) / max(1, congestionWindow)
            )
        }
    }

    private mutating func onCongestionEvent(
        sentTime: ContinuousClock.Instant, now: ContinuousClock.Instant
    ) {
        if let start = congestionRecoveryStartTime, sentTime <= start {
            return
        }
        congestionRecoveryStartTime = now
        ssthresh = max(congestionWindow / 2, minimumWindow)
        congestionWindow = ssthresh
    }

    private static func isRetransmittable(_ frame: QUICFrame) -> Bool {
        switch frame {
            case .padding, .ack, .ping:
                false
            default:
                true
        }
    }
}
