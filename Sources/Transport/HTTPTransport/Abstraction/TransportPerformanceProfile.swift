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
    /// Uncapped default: spawns one event loop per **every** online logical CPU (including
    /// efficiency cores on Apple Silicon and all hyperthreads on x86/Linux) and sets a 4,096 listen
    /// backlog — matching Go, Tokio, nginx, Caddy, and SwiftNIO.
    case maximumThroughput
    /// Power-conscious preset: limits event loops to Apple Silicon performance cores (or up to 8–16
    /// cores on homogeneous CPUs) and a 1,024 backlog to preserve background headroom / battery life.
    case balanced
}
