//
//  TransportPerformanceProfile.swift
//  HTTPTransport
//
//  Hardware sizing presets for POSIX event-loop backbones (`POSIXKqueue`, `SwiftSystem`,
//  `POSIXEpoll`, `PortableTLS`). Lets operators trade energy efficiency / P-core-only defaults
//  against full-machine utilization (all P + E cores or all hyperthreads).
//

/// Hardware sizing preset for event-loop threads and listen queues.
public enum TransportPerformanceProfile: Sendable, Equatable {
    /// Balanced default: sizes event loops to Apple Silicon performance cores (or up to 8–16 cores
    /// on homogeneous CPUs) so efficiency cores stay free for background work and battery life.
    case balanced
    /// Maximum-throughput sizing: spawns one event loop per **every** online logical CPU (including
    /// efficiency cores on Apple Silicon and all hyperthreads on x86/Linux) and raises the default
    /// listen backlog to 4,096.
    case maximumThroughput
}
