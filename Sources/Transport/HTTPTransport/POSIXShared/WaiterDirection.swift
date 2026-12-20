//
//  WaiterDirection.swift
//  HTTPTransport
//
//  Identifies a readiness direction on a POSIX descriptor.
//

/// Identifies a readiness direction on a descriptor.
enum WaiterDirection: Sendable {
    case read
    case write
}
