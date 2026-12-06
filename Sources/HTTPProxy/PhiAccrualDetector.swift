//
//  PhiAccrualDetector.swift
//  HTTPProxy
//
//  Implementation of the Phi Accrual Failure Detector (Hayashibara, Défago, Yared & Katayama,
//  "The φ Accrual Failure Detector", IEEE SRDS 2004).
//
//  Instead of a brittle binary timeout that triggers false positives during GC/network jitter or
//  misses failures for too long, tracks a sliding window of heartbeat inter-arrival intervals and
//  computes a continuous suspicion level:
//      φ(t) = -log10(P_later(t - t_last))
//  approximated cleanly from the sampled exponential/normal inter-arrival mean and variance.
//

internal import Foundation
public import HTTPConcurrency

/// Continuous accrual failure detector (Hayashibara et al., SRDS 2004).
public struct PhiAccrualDetector: Sendable, Equatable {
    /// Suspicion threshold above which a peer is deemed failed (default `8.0` ≈ 10⁻⁸ false-positive rate).
    public let threshold: Double
    /// Maximum inter-arrival samples retained in the sliding window.
    public let maxSamples: Int
    /// Floor on standard deviation (seconds) preventing division-by-zero on perfectly regular heartbeats.
    public let minStdDevSeconds: Double

    private var lastHeartbeatNanos: MonotonicNanoseconds?
    private var intervals: [Double] = []
    private var intervalSum: Double = 0
    private var intervalSumSquares: Double = 0

    /// Creates a φ-accrual failure detector.
    public init(
        threshold: Double = 8.0,
        maxSamples: Int = 200,
        minStdDevSeconds: Double = 0.1
    ) {
        self.threshold = max(0.5, threshold)
        self.maxSamples = max(4, maxSamples)
        self.minStdDevSeconds = max(0.001, minStdDevSeconds)
    }

    /// Records a healthy heartbeat observed at monotonic timestamp `now`.
    public mutating func heartbeat(at now: MonotonicNanoseconds) {
        defer { lastHeartbeatNanos = now }
        guard let previous = lastHeartbeatNanos else {
            return
        }
        let deltaSec = max(1e-6, Double(now &- previous) / 1_000_000_000.0)
        if intervals.count == maxSamples {
            let evicted = intervals.removeFirst()
            intervalSum -= evicted
            intervalSumSquares -= evicted * evicted
        }
        intervals.append(deltaSec)
        intervalSum += deltaSec
        intervalSumSquares += deltaSec * deltaSec
    }

    /// Whether at least two heartbeats have established an inter-arrival baseline.
    public var hasBaseline: Bool { !intervals.isEmpty }

    /// Computes the current suspicion value φ at monotonic timestamp `now`.
    ///
    /// Returns `0.0` before at least two heartbeats establish an initial baseline.
    public func phi(at now: MonotonicNanoseconds) -> Double {
        guard let last = lastHeartbeatNanos, !intervals.isEmpty else {
            return 0.0
        }
        let elapsed = max(0.0, Double(now &- last) / 1_000_000_000.0)
        let count = Double(intervals.count)
        let mean = intervalSum / count
        let variance = max(0.0, (intervalSumSquares / count) - (mean * mean))
        let stdDev = max(minStdDevSeconds, sqrt(variance))

        // Logistic approximation of the normal CDF survival tail (Akka/Hayashibara §3):
        // P_later(t) ≈ 1 / (1 + exp(y * (1.5976 + 0.070566 * y^2))) where y = (elapsed - mean) / stdDev.
        let y = (elapsed - mean) / stdDev
        let e = exp(-y * (1.5976 + 0.070566 * y * y))
        let pLater = y > 0 ? (e / (1.0 + e)) : (1.0 - 1.0 / (1.0 + e))
        guard pLater > 0 else {
            return .infinity
        }
        return max(0.0, -log10(pLater))
    }

    /// Whether the peer is currently suspected failed (`phi(at: now) >= threshold`).
    public func isAvailable(at now: MonotonicNanoseconds) -> Bool {
        phi(at: now) < threshold
    }
}
