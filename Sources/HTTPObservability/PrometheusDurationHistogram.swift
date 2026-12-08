//
//  PrometheusDurationHistogram.swift
//  HTTPObservability
//
//  A Prometheus histogram over durations — what a swift-metrics `Timer` becomes (a histogram, not a
//  summary: quantiles then aggregate across instances server-side, which client-computed summary
//  quantiles cannot). The record path runs once per response, so it stays allocation-free: a binary
//  search for the bucket (O(log k)), then three in-place mutations under one `Mutex` — the multi-word
//  state (bucket counts + exact `Duration` sum + count) is one invariant, so a scrape under the same
//  lock always observes a consistent snapshot (buckets monotone under cumulation, `+Inf` == `_count`).
//  Bucket counts are stored per-bucket and cumulated at scrape time, where allocation is fine.
//
//  The sum is an exact fixed-point `Duration` (128-bit attoseconds), not a `Double` and not `Int64`
//  nanoseconds — no rounding drift, and no overflow trap at high throughput (an Int64 nanosecond sum
//  overflows after ~107 days at 200k rps x 5 ms).
//

public import Metrics
internal import Synchronization

/// A histogram of durations, rendered as Prometheus `_bucket` / `_sum` / `_count` samples in seconds.
///
/// Conforms to swift-metrics' `TimerHandler` seam.
public final class PrometheusDurationHistogram: Sendable, TimerHandler {
    /// The sanitized metric name.
    let name: String
    /// The sanitized labels, in registration order.
    let labels: [(String, String)]
    /// The bucket upper bounds, ascending.
    var bucketBounds: [Duration] { core.bucketBounds }

    private let core: PrometheusHistogramCore<Duration>

    init(name: String, labels: [(String, String)], buckets: [Duration]) {
        self.name = name
        self.labels = labels
        core = PrometheusHistogramCore(name: name, labels: labels, buckets: buckets) {
            value, buffer in
            PrometheusExposition.writeSeconds(of: value, into: &buffer)
        }
    }

    deinit {
        // Nothing beyond ARC — the registry drops its reference on unregistration.
    }

    /// Records one observation given in nanoseconds (the swift-metrics `Timer` seam).
    public func recordNanoseconds(_ duration: Int64) {
        record(.nanoseconds(max(duration, 0)))
    }

    /// Records one observation (negative durations clamp to zero — time does not run backwards).
    public func record(_ duration: Duration) {
        core.record(max(duration, .zero))
    }

    /// Appends this series' `_bucket` / `_sum` / `_count` lines to the exposition.
    func emit(into buffer: inout [UInt8]) {
        core.emit(into: &buffer)
    }
}
