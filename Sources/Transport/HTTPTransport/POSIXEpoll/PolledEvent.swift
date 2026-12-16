//
//  PolledEvent.swift
//  HTTPTransport
//
//  One readiness notification a ``ReadinessPoller`` hands the event loop.
//

#if canImport(Glibc) || canImport(Musl)

    /// One readiness notification: the descriptor and an `epoll`-style event mask (`EPOLLIN`, `EPOLLOUT`, `EPOLLERR`,
    /// `EPOLLHUP`).
    struct PolledEvent: Sendable {
        var fd: Int32
        var events: UInt32
    }
#endif
