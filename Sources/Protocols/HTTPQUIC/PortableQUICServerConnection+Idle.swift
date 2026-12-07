internal import HTTPTLS
internal import Synchronization

//
//  PortableQUICServerConnection+Idle.swift
//  HTTPQUIC
//
//  RFC 9000 §10.1 on the portable server: one timer per connection, asleep until the idle or
//  handshake deadline, discarding the connection silently once it passes.
//

extension PortableQUICServerConnection {
    /// Starts the timer that discards the connection once its idle deadline passes (§10.1).
    ///
    /// It sleeps until the deadline and re-arms when activity moved it, so an idle server does not
    /// wake for connections that are busy.
    func startIdleTimer() {
        let task = Task { [weak self] in
            while let deadline = self?.core.withLock({ $0.closed ? nil : $0.idle.deadline }) {
                try? await Task.sleep(until: deadline, clock: .continuous)
                guard !Task.isCancelled, let self else {
                    return
                }
                if core.withLock({ $0.idle.isExpired(at: .now) }) {
                    await discard()
                    return
                }
            }
        }
        idleTimer.withLock { $0 = task }
    }
}

extension PortableQUICServerConnection.CoreState {
    /// Restarts the idle timer for an authenticated datagram; adopts the client's timeout once the
    /// handshake is done.
    mutating func noteActivity(authenticated: Bool) {
        let now = ContinuousClock.now
        if authenticated { idle.recordActivity(at: now) }
        guard handshakeComplete, !idle.handshakeComplete else {
            return
        }
        let peer = tls.peerQUICTransportParameters.flatMap {
            try? QUICTransportParameters.decode($0)
        }
        peerTransportParameters = peer
        idle.handshakeCompleted(
            peerIdleTimeout: peer.map { .milliseconds(Int64(clamping: $0.maxIdleTimeoutMs)) },
            at: now
        )
    }
}
