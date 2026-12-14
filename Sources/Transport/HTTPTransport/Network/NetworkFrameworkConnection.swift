//
//  NetworkFrameworkConnection.swift
//  HTTPTransport
//
//  Bridges a Network.framework NWConnection to the TransportConnection abstraction — callback-based
//  send/receive become async via continuations.
//

internal import Contracts
internal import Foundation
internal import Network

/// A ``TransportConnection`` backed by a Network.framework `NWConnection`.
///
/// `NWConnection`'s `send`, `receive`, and `cancel` are documented thread-safe, and this wrapper
/// adds no mutable Swift state of its own, so it is safe to share across tasks — hence
/// `@unchecked Sendable`. The connection's callback I/O is bridged to `async` with continuations.
public final class NetworkFrameworkConnection: UnleasedTransportConnection, @unchecked Sendable {
    /// The connection's stable identifier.
    public let id: TransportConnectionID

    /// The peer's address.
    public let peer: TransportAddress

    /// The admission slot charged for this connection at accept time (audit F8) — before the TLS
    /// handshake, so a peer stalled mid-handshake still counts against the ceiling.
    public let admissionTicket: AdmissionTicket?

    /// The ALPN-negotiated protocol (RFC 7301), captured once the handshake reached `.ready`.
    public let negotiatedApplicationProtocol: String?

    /// The negotiated TLS version, captured at `.ready`; `nil` over cleartext.
    public let negotiatedTLSVersion: TLSVersion?

    /// Whether this connection arrived over TLS (so ALPN was advertised and is enforced).
    public let isSecure: Bool

    /// The verified client-certificate identity (mutual TLS), captured at `.ready`, or `nil` when no
    /// client certificate was presented (G3: the DER chain, leaf subject, and leaf SANs).
    public let tlsPeerIdentity: TLSPeerIdentity?

    /// The verified client-certificate subject (the leaf subject of ``tlsPeerIdentity``).
    public var tlsPeerSubject: String? { tlsPeerIdentity?.subject }

    private let connection: NWConnection

    /// Post-ready `NWConnection` state disposition: terminal `.failed` must cancel the underlying
    /// connection immediately so parked `receive`/`send` callbacks wake up instead of stranding
    /// pooled multiplexed drivers on a dead flow.
    @Proof(.realizes, .smt2("shouldCancelOnPostReadyState"))
    @Proof(.realizes, .tla("HTTP2DriverLifecycle!FailedTransportNotRetained"))
    @Spec(ensures: ["implies(isFailed, result)", "implies(!isFailed, !result)"])
    static func shouldCancelOnPostReadyState(isFailed: Bool) -> Bool {
        isFailed
    }

    /// Wraps a connection that has reached `.ready`, recording its negotiated ALPN protocol and, for
    /// mutual TLS, the verified client-certificate identity.
    init(
        id: TransportConnectionID,
        connection: NWConnection,
        negotiatedApplicationProtocol: String?,
        isSecure: Bool,
        tlsPeerIdentity: TLSPeerIdentity? = nil,
        admissionTicket: AdmissionTicket? = nil
    ) {
        self.id = id
        self.peer = Self.address(of: connection.endpoint)
        self.negotiatedApplicationProtocol = negotiatedApplicationProtocol
        self.negotiatedTLSVersion = NetworkFrameworkTLS.negotiatedTLSVersion(of: connection)
        self.isSecure = isSecure
        self.tlsPeerIdentity = tlsPeerIdentity
        self.connection = connection
        self.admissionTicket = admissionTicket
        // Once `.ready`, observe terminal `.failed` transitions (e.g. interface drop / sleep-wake
        // `ENETDOWN`) and cancel the connection so parked `receive`/`send` callbacks unblock
        // immediately rather than stranding a dead pooled driver in `HTTPConnectionPool`.
        connection.stateUpdateHandler = { [weak connection] state in
            switch state {
                case .failed:
                    if Self.shouldCancelOnPostReadyState(isFailed: true) {
                        connection?.stateUpdateHandler = nil
                        connection?.cancel()
                    }
                case .cancelled:
                    connection?.stateUpdateHandler = nil
                default:
                    break
            }
        }
        if case .failed = connection.state, Self.shouldCancelOnPostReadyState(isFailed: true) {
            connection.stateUpdateHandler = nil
            connection.cancel()
        }
    }

    deinit {
        // No teardown beyond ARC.
    }

    /// Receives up to `maxLength` inbound bytes, or `nil` once the peer half-closes (EOF).
    ///
    /// Honors per-call task cancellation (the ``TransportConnection`` receive contract): a per-read
    /// handler cancels the `NWConnection`, which fires this receive's completion with an error, and
    /// the lapse surfaces as `CancellationError`. Every receive on this backbone rides a framework
    /// callback anyway, so — unlike the loop-pinned backbones (audit CC4) — there is no handler-free
    /// hot path to preserve.
    public func receive(maxLength: Int) async throws -> [UInt8]? {
        let bytes: [UInt8]?
        do {
            bytes = try await withTaskCancellationHandler {
                // Checked continuations avoid the Swift 6.4 TSan result-slot report reproduced
                // when asynchronous callbacks resume unsafe continuations.
                try await withCheckedThrowingContinuation { continuation in
                    connection.receive(
                        minimumIncompleteLength: 1,
                        maximumLength: max(1, maxLength)
                    ) { data, _, isComplete, error in
                        if let error {
                            continuation.resume(throwing: error)
                        }
                        else if let data, !data.isEmpty {
                            continuation.resume(returning: [UInt8](data))
                        }
                        else if isComplete {
                            continuation.resume(returning: nil)  // peer half-closed
                        }
                        else {
                            continuation.resume(returning: [])
                        }
                    }
                }
            } onCancel: {
                self.cancelUnderlying()
            }
        }
        catch _ where Task.isCancelled {
            // The receive failed because this task's cancellation tore the connection down — report
            // the standard cancellation signal instead of the framework error.
            throw CancellationError()
        }
        // A cancelled `NWConnection` can also complete the pending receive as a clean end-of-stream
        // (no error); when this task's own cancellation manufactured that EOF, report the standard
        // signal rather than a fake peer half-close.
        if bytes == nil {
            try Task.checkCancellation()
        }
        return bytes
    }

    /// Receives up to `maxLength` inbound bytes, **appending** them to `buffer`, and returns the count
    /// appended (`0` at EOF).
    ///
    /// The allocation-lean read path (audit #7): Network.framework hands back its own `Data`, so this
    /// copies those bytes straight into the caller's `buffer` via `Data.withUnsafeBytes` — one copy,
    /// dropping the intermediate `[UInt8]` chunk the protocol default builds before appending it. The
    /// branch semantics mirror ``receive(maxLength:)`` (error / data / EOF / spurious empty wakeup),
    /// as does the per-call cancellation handling (the ``TransportConnection`` receive contract).
    public func receive(into buffer: inout [UInt8], maxLength: Int) async throws -> Int {
        let received: Data?
        do {
            received = try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation {
                    (continuation: CheckedContinuation<Data?, any Error>) in
                    connection.receive(
                        minimumIncompleteLength: 1,
                        maximumLength: max(1, maxLength)
                    ) { data, _, isComplete, error in
                        if let error {
                            continuation.resume(throwing: error)
                        }
                        else if let data, !data.isEmpty {
                            continuation.resume(returning: data)
                        }
                        else if isComplete {
                            continuation.resume(returning: nil)  // peer half-closed
                        }
                        else {
                            continuation.resume(returning: Data())
                        }
                    }
                }
            } onCancel: {
                self.cancelUnderlying()
            }
        }
        catch _ where Task.isCancelled {
            // See ``receive(maxLength:)`` — a cancel-torn receive reports the standard signal.
            throw CancellationError()
        }
        // Append the received bytes in place — no intermediate `[UInt8]`; `nil` (EOF) and an empty
        // payload both append nothing and report `0`, matching the protocol-default behaviour. A
        // cancel-manufactured EOF reports the standard signal instead (see ``receive(maxLength:)``).
        guard let received, !received.isEmpty else {
            if received == nil {
                try Task.checkCancellation()
            }
            return 0
        }
        unsafe received.withUnsafeBytes { unsafe buffer.append(contentsOf: $0) }
        return received.count
    }

    /// Sends `bytes` to the peer, completing once Network.framework has accepted them.
    ///
    /// Honors per-call task cancellation (FIX #6): a reaped write — the idle watchdog cancelling the
    /// serve loop's child task when a slow-reading peer has filled the socket send buffer past the idle
    /// deadline — cancels the `NWConnection`, which fires this send's completion with an error, so the
    /// call unblocks instead of pinning the serve task forever. Without this, only the POSIX backbones
    /// (which cancel their send syscall) honored the reap; `NWConnection.send` did not.
    public func send(_ bytes: [UInt8]) async throws {
        // DispatchData copies into an immutable OS-managed buffer without a second Swift Data copy.
        let payload = bytes.withUnsafeBytes { raw in
            unsafe DispatchData(bytes: raw)
        }
        do {
            try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation {
                    (continuation: CheckedContinuation<Void, any Error>) in
                    connection.send(
                        content: payload,
                        completion: .contentProcessed { error in
                            if let error {
                                continuation.resume(throwing: error)
                            }
                            else {
                                continuation.resume()
                            }
                        }
                    )
                }
            } onCancel: {
                self.cancelUnderlying()
            }
        }
        catch _ where Task.isCancelled {
            // The send failed because this task's cancellation tore the connection down — report the
            // standard cancellation signal, matching the receive contract on this backbone.
            throw CancellationError()
        }
    }

    /// Sends `head` and `body` inside a single `NWConnection.batch` without coalescing them into a
    /// temporary `[UInt8]`, using `DispatchData` directly.
    public func send(_ head: [UInt8], _ body: [UInt8]) async throws {
        guard !body.isEmpty else {
            try await send(head)
            return
        }
        try await sendBatch([head, body])
    }

    /// Sends `head`, `body`, and `tail` inside a single `NWConnection.batch` (HTTP/1.1 chunked
    /// streaming: size line + payload + `\r\n`, issue #2) with zero payload coalescing copies.
    public func send(_ head: [UInt8], _ body: [UInt8], _ tail: [UInt8]) async throws {
        guard !body.isEmpty || !tail.isEmpty else {
            try await send(head)
            return
        }
        try await sendBatch([head, body, tail])
    }

    private func sendBatch(_ parts: [[UInt8]]) async throws {
        let nonEmpty = parts.filter { !$0.isEmpty }
        guard !nonEmpty.isEmpty else {
            return
        }
        do {
            try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation {
                    (continuation: CheckedContinuation<Void, any Error>) in
                    let lastIndex = nonEmpty.count - 1
                    connection.batch {
                        for (index, part) in nonEmpty.enumerated() {
                            let payload = part.withUnsafeBytes { raw in
                                unsafe DispatchData(bytes: raw)
                            }
                            if index == lastIndex {
                                connection.send(
                                    content: payload,
                                    completion: .contentProcessed { error in
                                        if let error {
                                            continuation.resume(throwing: error)
                                        }
                                        else {
                                            continuation.resume()
                                        }
                                    }
                                )
                            }
                            else {
                                connection.send(content: payload, completion: .idempotent)
                            }
                        }
                    }
                }
            } onCancel: {
                self.cancelUnderlying()
            }
        }
        catch _ where Task.isCancelled {
            throw CancellationError()
        }
    }

    /// Cancels the underlying connection.
    public func close() async {
        cancelUnderlying()
    }

    /// Cancels the underlying connection synchronously to unblock a parked receive/send (audit CC4) —
    /// the server's once-per-connection cancellation handler calls this; `NWConnection.cancel()` is
    /// idempotent.
    public func cancel() {
        cancelUnderlying()
    }

    private func cancelUnderlying() {
        connection.stateUpdateHandler = nil
        connection.cancel()
    }

    static func address(of endpoint: NWEndpoint) -> TransportAddress {
        if case .hostPort(let host, let port) = endpoint {
            return TransportAddress(host: "\(host)", port: port.rawValue)
        }
        return TransportAddress(host: "\(endpoint)", port: 0)
    }
}
