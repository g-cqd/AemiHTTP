//
//  QUICPacer.swift
//  HTTPQUIC
//
//  RFC 9002 §7.7 — packet pacing. Spreads large congestion-window bursts across an RTT at
//  `rate = 1.25 * cwnd / smoothedRTT` using a token bucket capped at a 10-packet burst.
//  When the wait for the next packet is below the OS timer granularity (`1 ms`, such as on
//  sub-millisecond loopback paths), sending proceeds immediately without arming a timer.
//

/// Token-bucket packet pacer (RFC 9002 §7.7).
public struct QUICPacer: Sendable {
    /// Maximum immediate burst before pacing defers further packets (10 full packets, RFC 9002 §7.7).
    public static let defaultBurstBytes = 10 * QUICLossRecovery.maxDatagramSize
    /// Minimum wait worth deferring to a timer (matches `QUICLossRecovery.kGranularity`, §6.1.2).
    public static let minimumDeferral: Duration = .milliseconds(1)

    /// Burst capacity in octets.
    public let burstBytes: Int
    /// Currently available tokens in octets (may briefly go negative by one packet).
    public private(set) var tokens: Double
    /// Timestamp of the last token refill.
    private var lastUpdate: ContinuousClock.Instant?

    /// Creates a pacer starting with a full burst allowance.
    public init(burstBytes: Int = defaultBurstBytes) {
        self.burstBytes = max(QUICLossRecovery.maxDatagramSize, burstBytes)
        self.tokens = Double(self.burstBytes)
    }

    /// How many bytes may be sent immediately at `now`, refilling tokens at
    /// `1.25 * cwnd / smoothedRTT` (RFC 9002 §7.7).
    ///
    /// Returns `(allowance, nextSend)`: `allowance` is at least 0 (the octets permitted right now);
    /// when `allowance < QUICLossRecovery.maxDatagramSize`, `nextSend` is the earliest instant at
    /// which one full packet will be ready (always `>= now + minimumDeferral`). On sub-millisecond
    /// paths where a full packet refills faster than ``minimumDeferral``, returns `(cwnd, nil)` so
    /// loopback traffic never stalls on coarse OS timers.
    public mutating func budget(
        cwnd: Int,
        smoothedRTT: Duration,
        at now: ContinuousClock.Instant = .now
    ) -> (allowance: Int, nextSend: ContinuousClock.Instant?) {
        let rate = bytesPerSecond(cwnd: cwnd, smoothedRTT: smoothedRTT)
        refill(rate: rate, at: now)

        // Sub-millisecond paths (loopback / local fabric) are faster than timer granularity.
        if smoothedRTT < Self.minimumDeferral {
            tokens = Double(burstBytes)
            return (max(cwnd, burstBytes), nil)
        }

        if tokens >= Double(QUICLossRecovery.maxDatagramSize) {
            return (Int(tokens), nil)
        }
        let deficit = Double(QUICLossRecovery.maxDatagramSize) - tokens
        let waitSeconds = max(0.001, deficit / max(1.0, rate))
        let waitNanos = Int64(min(Double(Int64.max / 2), waitSeconds * 1_000_000_000.0))
        return (0, now + .nanoseconds(waitNanos))
    }

    /// Debits `bytes` actually transmitted at `now`.
    public mutating func recordSent(
        _ bytes: Int,
        cwnd: Int,
        smoothedRTT: Duration,
        at now: ContinuousClock.Instant = .now
    ) {
        let rate = bytesPerSecond(cwnd: cwnd, smoothedRTT: smoothedRTT)
        refill(rate: rate, at: now)
        tokens -= Double(max(0, bytes))
        if tokens < -Double(burstBytes) {
            tokens = -Double(burstBytes)
        }
    }

    /// `1.25 * cwnd / smoothedRTT` in bytes per second (RFC 9002 §7.7).
    func bytesPerSecond(cwnd: Int, smoothedRTT: Duration) -> Double {
        let rttSeconds =
            Double(smoothedRTT.components.seconds)
            + Double(smoothedRTT.components.attoseconds) * 1e-18
        let clampedRTT = max(5e-5, rttSeconds)
        return (1.25 * Double(max(QUICLossRecovery.maxDatagramSize, cwnd))) / clampedRTT
    }

    private mutating func refill(rate: Double, at now: ContinuousClock.Instant) {
        guard let previous = lastUpdate else {
            lastUpdate = now
            return
        }
        lastUpdate = now
        guard now > previous else {
            return
        }
        let elapsed = now - previous
        let seconds =
            Double(elapsed.components.seconds) + Double(elapsed.components.attoseconds) * 1e-18
        tokens = min(Double(burstBytes), tokens + rate * seconds)
    }
}
