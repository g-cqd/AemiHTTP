//
//  QUICLossRecovery.swift
//  HTTPQUIC
//
//  RFC 9002 — QUIC Loss Detection and NewReno Congestion Control:
//    • §5 RTT estimation (`smoothedRTT`, `rttVar`, `minRTT`, `latestRTT`, `kInitialRtt = 333ms`).
//    • §6.1 Packet-threshold (`kPacketThreshold = 3`) and time-threshold (`9/8 * max(smoothedRTT, latestRTT)`) loss detection.
//    • §6.2 Probe Timeout (PTO) calculation with exponential backoff (`2^ptoCount`).
//    • §7 NewReno congestion controller (slow start, recovery, congestion avoidance, `bytesInFlight`, `congestionWindow`).
//

/// A tracked in-flight packet stored until acknowledged or declared lost (RFC 9002 §A.1).
public struct QUICSentPacket: Sendable {
    /// Monotonic packet number within its encryption space.
    public let packetNumber: UInt64
    /// Monotonic timestamp when the packet was sent.
    public let timeSent: ContinuousClock.Instant
    /// Wire size of the packet in bytes.
    public let sentBytes: Int
    /// Whether this packet counts as ack-eliciting (RFC 9002 §2).
    public let ackEliciting: Bool
    /// Retransmittable frames carried in this packet.
    public let frames: [QUICFrame]

    /// Creates a tracked sent-packet record.
    public init(
        packetNumber: UInt64,
        timeSent: ContinuousClock.Instant,
        sentBytes: Int,
        ackEliciting: Bool,
        frames: [QUICFrame]
    ) {
        self.packetNumber = packetNumber
        self.timeSent = timeSent
        self.sentBytes = sentBytes
        self.ackEliciting = ackEliciting
        self.frames = frames
    }
}

/// Result of processing an inbound `ACK` frame in ``QUICLossRecovery``.
public struct QUICAckOutcome: Sendable {
    /// Frames from packets declared lost that must be retransmitted (CRYPTO, STREAM, RESET_STREAM, MAX_DATA, etc.).
    public let lostFrames: [QUICFrame]
    /// Number of newly acknowledged bytes removed from `bytesInFlight`.
    public let newlyAckedBytes: Int
}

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
    /// Peer's advertised `max_ack_delay`.
    public let maxAckDelay: Duration

    /// Minimum congestion window (`2 * maxDatagramSize`).
    public let minimumWindow: Int
    /// Current NewReno congestion window in bytes.
    public private(set) var congestionWindow: Int
    /// NewReno slow-start threshold in bytes.
    public private(set) var ssthresh: Int = Int.max
    /// Total ack-eliciting bytes currently in flight.
    public private(set) var bytesInFlight: Int = 0
    private var congestionRecoveryStartTime: ContinuousClock.Instant?

    private var sentPackets: [QUICPacketSpace: [UInt64: QUICSentPacket]] = [:]
    private var largestAcked: [QUICPacketSpace: UInt64] = [:]

    /// Creates a fresh RFC 9002 loss-recovery and congestion-control state machine.
    public init(maxAckDelay: Duration = .milliseconds(25)) {
        self.maxAckDelay = maxAckDelay
        let minW = 2 * Self.maxDatagramSize
        self.minimumWindow = minW
        self.congestionWindow = min(10 * Self.maxDatagramSize, max(14_720, minW))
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
        }
    }

    /// Processes an inbound `ACK` frame, updates RTT, detects lost packets, and advances NewReno (RFC 9002 §A.7).
    public mutating func onAckReceived(
        space: QUICPacketSpace,
        largestAcked incomingLargest: UInt64,
        ackDelayMs: UInt64,
        firstRange: UInt64,
        extraRanges: [QUICACKRange],
        now: ContinuousClock.Instant = .now
    ) -> QUICAckOutcome {
        if let prevLargest = largestAcked[space] {
            if incomingLargest > prevLargest {
                largestAcked[space] = incomingLargest
            }
        }
        else {
            largestAcked[space] = incomingLargest
        }

        // Expand ACK ranges into acknowledged packet intervals
        var ranges: [ClosedRange<UInt64>] = []
        let firstLow = incomingLargest >= firstRange ? incomingLargest - firstRange : 0
        ranges.append(firstLow ... incomingLargest)
        var smallest = firstLow
        for extra in extraRanges {
            let gap = extra.gap + 2
            guard smallest >= gap else { break }
            let high = smallest - gap
            let low = high >= extra.length ? high - extra.length : 0
            ranges.append(low ... high)
            smallest = low
        }

        var newlyAcked: [QUICSentPacket] = []
        if var table = sentPackets[space] {
            for (pn, pkt) in table where ranges.contains(where: { $0.contains(pn) }) {
                newlyAcked.append(pkt)
                table.removeValue(forKey: pn)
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
                updateRTT(latest: sample, ackDelay: .milliseconds(Int64(ackDelayMs)))
            }
        }

        var ackedBytes = 0
        for pkt in newlyAcked where pkt.ackEliciting {
            bytesInFlight = max(0, bytesInFlight - pkt.sentBytes)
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

    /// Computes the current Probe Timeout duration `smoothedRTT + max(4*rttVar, kGranularity) + maxAckDelay`,
    /// scaled by `2^ptoCount` (RFC 9002 §6.2.1).
    public func ptoDuration() -> Duration {
        let fourVar = rttVar * 4
        let base = smoothedRTT + max(fourVar, Self.kGranularity) + maxAckDelay
        let shift = min(ptoCount, 6)
        return base * (1 << shift)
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

    private mutating func detectLostPackets(
        space: QUICPacketSpace,
        now: ContinuousClock.Instant
    ) -> [QUICSentPacket] {
        guard let largest = largestAcked[space], var table = sentPackets[space], !table.isEmpty
        else {
            return []
        }
        let maxRTT = max(latestRTT, smoothedRTT)
        let lossDelay = max((maxRTT * 9) / 8, Self.kGranularity)
        var lost: [QUICSentPacket] = []
        for (pn, pkt) in table where pn < largest {
            let packetThresholdLost = (largest - pn) >= Self.kPacketThreshold
            let timeThresholdLost = (now - pkt.timeSent) >= lossDelay
            if packetThresholdLost || timeThresholdLost {
                lost.append(pkt)
                table.removeValue(forKey: pn)
                if pkt.ackEliciting {
                    bytesInFlight = max(0, bytesInFlight - pkt.sentBytes)
                }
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
                1, (Self.maxDatagramSize * pkt.sentBytes) / max(1, congestionWindow))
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
            case .padding, .ack, .ping: false
            default: true
        }
    }
}
