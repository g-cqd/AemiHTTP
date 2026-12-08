//
//  PrometheusValueHistogram.swift
//  HTTPObservability
//
//  A Prometheus histogram over plain values — what an AGGREGATING swift-metrics `Recorder` (a
//  `Summary` in swift-metrics 2.x terms) becomes. Same engine as ``PrometheusDurationHistogram``
//  (``PrometheusHistogramCore``) with `Double` in place of `Duration`. The two stay separate public
//  types so the timer keeps an exact fixed-point sum while values keep native `Double` arithmetic.
//

public import Metrics
internal import Synchronization

/// A histogram of values, rendered as Prometheus `_bucket` / `_sum` / `_count` samples.
///
/// Conforms to swift-metrics' `RecorderHandler` seam (the aggregating shape).
public final class PrometheusValueHistogram: Sendable, RecorderHandler {
    /// The sanitized metric name.
    let name: String
    /// The sanitized labels, in registration order.
    let labels: [(String, String)]
    /// The bucket upper bounds, ascending.
    var bucketBounds: [Double] { core.bucketBounds }

    private let core: PrometheusHistogramCore<Double>

    init(name: String, labels: [(String, String)], buckets: [Double]) {
        self.name = name
        self.labels = labels
        core = PrometheusHistogramCore(name: name, labels: labels, buckets: buckets) {
            value, buffer in
            PrometheusExposition.writeDouble(value, into: &buffer)
        }
    }

    deinit {
        // Nothing beyond ARC — the registry drops its reference on unregistration.
    }

    /// Records an integer observation (the swift-metrics `Recorder` seam).
    public func record(_ value: Int64) {
        record(Double(value))
    }

    /// Records one observation.
    public func record(_ value: Double) {
        core.record(value)
    }

    /// Appends this series' `_bucket` / `_sum` / `_count` lines to the exposition.
    func emit(into buffer: inout [UInt8]) {
        core.emit(into: &buffer)
    }
}
