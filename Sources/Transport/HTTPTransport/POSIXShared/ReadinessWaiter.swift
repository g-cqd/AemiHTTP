//
//  ReadinessWaiter.swift
//  HTTPTransport
//
//  One parked readiness waiter, identified by monotonic id so it can be unparked without comparing closures.
//

/// One parked readiness waiter, identified by monotonic `id` so it can be removed without comparing
/// closures.
struct ReadinessWaiter: Sendable {
    let id: UInt64
    let handler: @Sendable () -> Void
}
