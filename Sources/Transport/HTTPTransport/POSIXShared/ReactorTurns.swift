//
//  ReactorTurns.swift
//  HTTPTransport
//
//  How many times a readiness loop has returned from its wait (`kevent`, `epoll_wait`): the
//  observable cost of a loop when nothing happens. An idle loop must add none — a poll timeout
//  once woke every client process 80 times a second — and the reactor tests read it to prove so.
//

internal import Synchronization

/// A readiness loop's turn count, shared by the kqueue and epoll loops.
final class ReactorTurns: Sendable {
    private let count = Atomic<UInt64>(0)

    deinit {
        // No teardown beyond ARC.
    }

    /// The turns recorded so far.
    var value: UInt64 {
        count.load(ordering: .relaxed)
    }

    /// Records one return from the loop's wait.
    func record() {
        count.add(1, ordering: .relaxed)
    }
}
