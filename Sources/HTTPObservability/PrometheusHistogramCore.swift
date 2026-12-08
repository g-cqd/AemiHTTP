//
//  PrometheusHistogramCore.swift
//  HTTPObservability
//
//  The engine both Prometheus histograms share: binary-searched bucket, three in-place mutations
//  under one `Mutex` (bucket counts, sum and count are one invariant, so a scrape under the same lock
//  always sees buckets monotone under cumulation and `+Inf` == `_count`), and prerendered
//  `_bucket` / `_sum` / `_count` prefixes. The record path runs once per response and allocates
//  nothing; bucket counts are cumulated at scrape time, where allocation is fine.
//
//  Generic over the observed value so each histogram keeps its own arithmetic: the duration histogram
//  sums exact fixed-point `Duration`s, the value histogram native `Double`s. A class (one allocation
//  per series, at registration), not a non-copyable struct holding the `Mutex`: Swift 6.3's compiler
//  crashes on the generic non-copyable form.
//

internal import Synchronization

/// The storage, record path and exposition of one histogram series.
final class PrometheusHistogramCore<Value: Comparable & AdditiveArithmetic & Sendable>: Sendable {
    private struct State: Sendable {
        /// Per-bucket (NON-cumulative) observation counts; cumulated at scrape time.
        var bucketCounts: [Int]
        /// The sum of every recorded value.
        var sum: Value
        /// The total number of observations (also the `+Inf` bucket).
        var count: Int
    }

    /// The bucket upper bounds, ascending (deduplicated, finite; enforced by the registry).
    let bucketBounds: [Value]
    private let state: Mutex<State>
    /// Writes a value as the exposition renders it (seconds for durations, plain for values).
    private let write: @Sendable (Value, inout [UInt8]) -> Void
    /// Prerendered `name_bucket{labels,le="…"} ` prefixes, one per finite bucket.
    private let bucketPrefixes: [[UInt8]]
    private let infinityPrefix: [UInt8]
    private let sumPrefix: [UInt8]
    private let countPrefix: [UInt8]

    init(
        name: String,
        labels: [(String, String)],
        buckets: [Value],
        write: @escaping @Sendable (Value, inout [UInt8]) -> Void
    ) {
        bucketBounds = buckets
        self.write = write
        state = Mutex(
            State(bucketCounts: Array(repeating: 0, count: buckets.count), sum: .zero, count: 0)
        )
        let labelBytes = PrometheusExposition.renderedLabels(labels)
        bucketPrefixes = buckets.map { bound in
            var le: [UInt8] = []
            write(bound, &le)
            return Self.bucketPrefix(name: name, labelBytes: labelBytes, le: le)
        }
        let infinity = Array("+Inf".utf8)
        infinityPrefix = Self.bucketPrefix(name: name, labelBytes: labelBytes, le: infinity)
        sumPrefix = PrometheusExposition.renderedSamplePrefix(name: name + "_sum", labels: labels)
        let countName = name + "_count"
        countPrefix = PrometheusExposition.renderedSamplePrefix(name: countName, labels: labels)
    }

    /// Records one observation.
    func record(_ value: Value) {
        let index = firstBucketIndex(holding: value)
        state.withLock { state in
            if index < state.bucketCounts.count {
                state.bucketCounts[index] += 1
            }
            state.sum += value
            state.count += 1
        }
    }

    deinit {
        // Nothing beyond ARC.
    }

    /// Appends this series' `_bucket` / `_sum` / `_count` lines to the exposition.
    func emit(into buffer: inout [UInt8]) {
        let snapshot = state.withLock { locked in
            State(bucketCounts: locked.bucketCounts, sum: locked.sum, count: locked.count)
        }
        var cumulative = 0
        for (index, prefix) in bucketPrefixes.enumerated() {
            cumulative += snapshot.bucketCounts[index]
            buffer.append(contentsOf: prefix)
            buffer.append(contentsOf: String(cumulative).utf8)
            buffer.append(UInt8(ascii: "\n"))
        }
        buffer.append(contentsOf: infinityPrefix)
        buffer.append(contentsOf: String(snapshot.count).utf8)
        buffer.append(UInt8(ascii: "\n"))
        buffer.append(contentsOf: sumPrefix)
        write(snapshot.sum, &buffer)
        buffer.append(UInt8(ascii: "\n"))
        buffer.append(contentsOf: countPrefix)
        buffer.append(contentsOf: String(snapshot.count).utf8)
        buffer.append(UInt8(ascii: "\n"))
    }

    /// The index of the smallest bucket whose upper bound holds `value` (`bucketBounds.count` when
    /// only `+Inf` does).
    private func firstBucketIndex(holding value: Value) -> Int {
        var low = 0
        var high = bucketBounds.count
        while low < high {
            let mid = (low + high) / 2
            if bucketBounds[mid] < value {
                low = mid + 1
            }
            else {
                high = mid
            }
        }
        return low
    }

    private static func bucketPrefix(name: String, labelBytes: [UInt8], le: [UInt8]) -> [UInt8] {
        var prefix: [UInt8] = []
        prefix.append(contentsOf: name.utf8)
        prefix.append(contentsOf: "_bucket{".utf8)
        if !labelBytes.isEmpty {
            prefix.append(contentsOf: labelBytes)
            prefix.append(UInt8(ascii: ","))
        }
        prefix.append(contentsOf: "le=\"".utf8)
        prefix.append(contentsOf: le)
        prefix.append(contentsOf: "\"} ".utf8)
        return prefix
    }
}
