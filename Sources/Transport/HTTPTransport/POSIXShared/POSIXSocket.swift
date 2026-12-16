internal import HTTPCore

//
//  POSIXSocket.swift
//  HTTPTransport
//
//  Shared POSIX sockets plumbing for the BSD-socket backbones (swift-system, Dispatch, kqueue):
//  create/bind/listen a TCP socket, toggle non-blocking mode, resolve the peer, and classify
//  accept() failures. Keeps the three backbones DRY and consistent.
//
//  Standards: socket()/setsockopt()/bind()/listen()/getsockname()/fcntl()/getaddrinfo()/getnameinfo()
//  per POSIX.1-2017 (IEEE Std 1003.1-2017). TCP (RFC 9293) over IPv4 (RFC 791) or IPv6 (RFC 4291) —
//  the family is chosen from the host literal, matching Network.framework's reach (audit T-F12).
//
//  Portable across Darwin and Linux (Glibc) — the two `#if` branches below cover the only platform
//  divergences in this file (`SO_NOSIGPIPE` and `sockaddr_storage.ss_len`, both BSD-only).
//

#if canImport(Darwin)
    internal import Darwin
#elseif canImport(Glibc)
    internal import Glibc
#elseif canImport(Musl)
    internal import Musl
#endif

/// Stateless POSIX sockets helpers shared by the BSD-socket transport backbones.
enum POSIXSocket {
    /// How an `accept()` failure should be handled by an accept loop.
    enum AcceptOutcome {
        /// `EAGAIN`/`EWOULDBLOCK` — no connection is pending right now (a non-blocking socket is drained).
        case wouldBlock
        /// Transient (`EINTR`/`ECONNABORTED`) — retry immediately.
        case retry
        /// File-descriptor exhaustion (`EMFILE`/`ENFILE`) — back off briefly, then accept again.
        ///
        /// The *delay* is the caller's job, not this helper's: a `usleep` here would block whatever
        /// queue the accept loop runs on, and on the kqueue backbone that queue also drives every
        /// connection's I/O — so a shared sleep stalls live traffic (audit F-EMFILE). Each loop backs
        /// off in a way that never blocks an I/O-bearing queue.
        case backoff
        /// The listening descriptor is gone (`EBADF`/`EINVAL`) or unrecoverable — stop accepting.
        case stop
    }

    /// How long an accept loop waits out file-descriptor exhaustion before retrying (~10 ms).
    static let acceptBackoffMilliseconds = 10

    /// Creates, binds, and listens on a POSIX.1-2017 stream socket for IPv4 (RFC 791) or IPv6
    /// (RFC 4291), returning the descriptor and the OS-assigned port.
    ///
    /// The address family is resolved from `host` by `getaddrinfo` (a colon-bearing literal is IPv6),
    /// so a POSIX backbone reaches both families like Network.framework does (audit T-F12).
    static func makeListenSocket(
        // swiftlint:disable:next discouraged_default_parameter - reusePort is prefork opt-in
        host: String, port: UInt16, nonBlocking: Bool, reusePort: Bool = false, backlog: Int32
    ) throws -> (descriptor: Int32, port: UInt16) {
        var hints = unsafe addrinfo()
        unsafe hints.ai_family = AF_UNSPEC  // IPv4 or IPv6, chosen from the host literal
        // `SOCK_STREAM` imports as a plain `Int32` on Darwin but as the `__socket_type` enum on Glibc.
        #if canImport(Darwin)
            unsafe hints.ai_socktype = SOCK_STREAM
        #else
            unsafe hints.ai_socktype = cInt32(SOCK_STREAM)
        #endif
        unsafe hints.ai_flags = AI_PASSIVE  // a bindable (server) address
        var resolved: UnsafeMutablePointer<addrinfo>?
        guard unsafe getaddrinfo(host, String(port), &hints, &resolved) == 0,
            let info = unsafe resolved
        else {
            throw TransportError.bindFailed("getaddrinfo(\(host)) failed")
        }
        defer { unsafe freeaddrinfo(resolved) }
        let ai = unsafe info.pointee
        let rawFD = unsafe socket(ai.ai_family, ai.ai_socktype, ai.ai_protocol)
        guard rawFD >= 0 else { throw TransportError.bindFailed("socket() errno \(errno)") }

        var reuse: Int32 = 1
        let reuseLen = socklen_t(MemoryLayout<Int32>.size)
        _ = unsafe setsockopt(rawFD, SOL_SOCKET, SO_REUSEADDR, &reuse, reuseLen)
        if reusePort {
            // SO_REUSEPORT lets N prefork workers bind the same port; the kernel load-balances
            // accepted connections across them (a worker per core). Off by default so a second,
            // accidental instance still fails with EADDRINUSE rather than silently sharing the port.
            _ = unsafe setsockopt(
                rawFD,
                SOL_SOCKET,
                SO_REUSEPORT,
                &reuse,
                socklen_t(MemoryLayout<Int32>.size)
            )
        }
        setNoSIGPIPE(rawFD)
        if nonBlocking { setNonBlocking(rawFD) }

        guard unsafe bind(rawFD, ai.ai_addr, ai.ai_addrlen) == 0 else {
            let captured = errno
            close(rawFD)
            throw TransportError.bindFailed("bind() errno \(captured)")
        }
        guard listen(rawFD, backlog) == 0 else {
            let captured = errno
            close(rawFD)
            throw TransportError.bindFailed("listen() errno \(captured)")
        }
        return (rawFD, readBoundPort(of: rawFD))
    }

    /// Creates, binds, and listens on a UNIX-domain stream socket at `path` (`AF_UNIX`,
    /// POSIX.1-2017), unlinking a stale socket file first (the standard daemon restart behavior).
    ///
    /// The path must fit `sockaddr_un.sun_path` (103 usable octets on Darwin, 107 on Linux) — a
    /// longer one fails closed with ``TransportError/bindFailed(_:)``. The returned descriptor is
    /// non-blocking; peers carry no port, so the caller reports the path as the address.
    static func makeUnixListenSocket(
        path: String, backlog: Int32
    ) throws -> Int32 {
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(path.utf8)
        let capacity = MemoryLayout.size(ofValue: address.sun_path) - 1  // NUL terminator
        guard !pathBytes.isEmpty, pathBytes.count <= capacity else {
            throw TransportError.bindFailed(
                "unix socket path must be 1...\(capacity) octets (got \(pathBytes.count))"
            )
        }
        withUnsafeMutableBytes(of: &address.sun_path) { raw in
            unsafe raw.copyBytes(from: pathBytes)
            unsafe raw[pathBytes.count] = 0
        }
        #if canImport(Darwin)
            let rawFD = socket(AF_UNIX, SOCK_STREAM, 0)
        #else
            let rawFD = socket(AF_UNIX, cInt32(SOCK_STREAM), 0)
        #endif
        guard rawFD >= 0 else {
            throw TransportError.bindFailed("socket(AF_UNIX) errno \(errno)")
        }
        setNoSIGPIPE(rawFD)
        setNonBlocking(rawFD)
        // Best-effort: a stale socket file from a previous run would fail the bind.
        unsafe unlink(path)
        let length = socklen_t(MemoryLayout<sockaddr_un>.size)
        let bound = withUnsafePointer(to: &address) { pointer in
            unsafe pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                unsafe bind(rawFD, $0, length) == 0
            }
        }
        guard bound else {
            let captured = errno
            close(rawFD)
            throw TransportError.bindFailed("bind(\(path)) errno \(captured)")
        }
        let chmodStatus = path.withCString { unsafe chmod($0, mode_t(0o600)) }
        guard chmodStatus == 0 else {
            let captured = errno
            close(rawFD)
            unsafe unlink(path)
            throw TransportError.bindFailed("chmod(\(path), 0600) errno \(captured)")
        }
        guard listen(rawFD, backlog) == 0 else {
            let captured = errno
            close(rawFD)
            throw TransportError.bindFailed("listen(\(path)) errno \(captured)")
        }
        return rawFD
    }

    /// Marks a descriptor non-blocking via `fcntl(F_SETFL, O_NONBLOCK)`.
    static func setNonBlocking(_ rawFD: Int32) {
        let flags = fcntl(rawFD, F_GETFL, 0)
        _ = fcntl(rawFD, F_SETFL, flags | O_NONBLOCK)
    }

    /// Suppresses `SIGPIPE` on `rawFD` so a `write` to a peer that has closed its read end returns
    /// `EPIPE` instead of delivering `SIGPIPE` — whose default disposition would terminate the whole
    /// server process, a one-packet remote DoS (audit T-F1).
    ///
    /// Darwin exposes this as the `SO_NOSIGPIPE` socket option (POSIX.1-2017 has no portable
    /// equivalent for `write`; Linux would use `MSG_NOSIGNAL` on `send`). Set on the listen socket and
    /// on every accepted client socket so the entire byte path fails closed via `TransportError`.
    static func setNoSIGPIPE(_ rawFD: Int32) {
        #if canImport(Darwin)
            var on: Int32 = 1
            let size = socklen_t(MemoryLayout<Int32>.size)
            _ = unsafe setsockopt(rawFD, SOL_SOCKET, SO_NOSIGPIPE, &on, size)
        #else
            // Linux has no `SO_NOSIGPIPE`; the byte path suppresses SIGPIPE per-write with
            // `send(..., MSG_NOSIGNAL)` instead (so a peer RST mid-write yields EPIPE, not a fatal
            // signal — audit T-F1). Nothing to set on the descriptor here.
            _ = rawFD
        #endif
    }

    /// Disables Nagle's algorithm via `TCP_NODELAY` so a sub-MSS response flushes immediately,
    /// not after the ~40 ms delayed-ACK coalesce window.
    ///
    /// Nagle inflates tail latency on the small / keep-alive responses HTTP serves (the p99.9 the
    /// Bench/ comparison exposed). Set on every accepted client socket (RFC 9293); per-connection,
    /// since the listen socket carries no data.
    static func setNoDelay(_ rawFD: Int32) {
        var on: Int32 = 1
        // `IPPROTO_TCP` imports as `Int32` on Darwin but as `Int` on Glibc — normalize for `setsockopt`.
        _ = unsafe setsockopt(
            rawFD, Int32(IPPROTO_TCP), TCP_NODELAY, &on, socklen_t(MemoryLayout<Int32>.size)
        )
    }

    /// Reads the OS-assigned port via `getsockname()` (either address family).
    static func readBoundPort(of rawFD: Int32) -> UInt16 {
        guard let storage = localAddress(of: rawFD) else {
            return 0
        }
        return peerAddress(from: storage).port
    }

    /// Reads the local address a descriptor is bound to (`getsockname()`, POSIX.1-2017), or `nil`.
    ///
    /// The single `getsockname` call site, shared by ``readBoundPort(of:)`` and
    /// ``readBoundEndpoint(of:)`` so the two can never disagree about what the kernel said.
    private static func localAddress(of rawFD: Int32) -> sockaddr_storage? {
        var storage = sockaddr_storage()
        var length = socklen_t(MemoryLayout<sockaddr_storage>.size)
        let read = withUnsafeMutablePointer(to: &storage) { pointer in
            unsafe pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                unsafe getsockname(rawFD, $0, &length) == 0
            }
        }
        return read ? storage : nil
    }

    /// Reads the endpoint a listener actually bound via `getsockname()` — resolved family, realized port.
    ///
    /// The source of truth for ``ServerTransport/boundEndpoint`` on every POSIX backbone. It asks the
    /// *kernel* rather than re-deriving the answer from the configuration, which is the whole point:
    /// `port` `0` means "whichever the OS chose", `host` may have been a name or a wildcard, and audit
    /// F-04 is what happens when a listener reports the address it was asked for instead of the one it
    /// got. The literal comes back through `getnameinfo` + `NI_NUMERICHOST`, the same normalization
    /// ``BindEndpoint/resolve(host:port:)`` applies, so the two agree character for character.
    ///
    /// `nil` for a family that has no ``BindEndpoint`` — `AF_UNIX` (POSIX.1-2017), where the
    /// ``TransportBackbone/unixDomainSocket`` listener's address is a filesystem path and there is no
    /// port to report.
    static func readBoundEndpoint(of rawFD: Int32) -> BindEndpoint? {
        guard let storage = localAddress(of: rawFD) else {
            return nil
        }
        let family: BindEndpoint.Family
        switch Int32(storage.ss_family) {
            case AF_INET:
                family = .ipv4
            case AF_INET6:
                family = .ipv6
            default:
                return nil  // AF_UNIX and friends carry no address/port endpoint
        }
        let local = peerAddress(from: storage)
        guard !local.host.isEmpty else {
            return nil
        }
        return BindEndpoint(address: local.host, family: family, port: local.port)
    }

    /// Resolves the peer's numeric host and port from an accepted `sockaddr_storage` of either family
    /// (IPv4 RFC 791 / IPv6 RFC 4291) via `getnameinfo` — no per-family `inet_ntop` branching.
    static func peerAddress(from storage: sockaddr_storage) -> TransportAddress {
        var source = storage
        var hostBuffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        var serviceBuffer = [CChar](repeating: 0, count: Int(NI_MAXSERV))
        #if canImport(Darwin)
            let length = socklen_t(source.ss_len)
        #else
            // Linux's `sockaddr_storage` has no `ss_len`; `getnameinfo` accepts the full storage size.
            let length = socklen_t(MemoryLayout<sockaddr_storage>.size)
        #endif
        let status = withUnsafePointer(to: &source) { pointer in
            unsafe pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockaddrPointer in
                unsafe getnameinfo(
                    sockaddrPointer,
                    length,
                    &hostBuffer,
                    socklen_t(hostBuffer.count),
                    &serviceBuffer,
                    socklen_t(serviceBuffer.count),
                    NI_NUMERICHOST | NI_NUMERICSERV
                )
            }
        }
        guard status == 0 else {
            return TransportAddress(host: "", port: 0)
        }
        let service = string(fromCString: serviceBuffer)
        return TransportAddress(host: string(fromCString: hostBuffer), port: UInt16(service) ?? 0)
    }

    /// Decodes a null-terminated `CChar` buffer to a UTF-8 `String`, trimming at the NUL — the
    /// non-deprecated replacement for `String(cString:)`.
    private static func string(fromCString buffer: [CChar]) -> String {
        let bytes = buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
        return String(decoding: bytes, as: Unicode.UTF8.self)
    }

    /// Classifies an `accept()` failure into the action its loop should take.
    ///
    /// Pure classification — it never sleeps. `EMFILE`/`ENFILE` map to ``AcceptOutcome/backoff`` so the
    /// caller can delay off its I/O-bearing queue (audit F-EMFILE); the previous inline `usleep` here
    /// blocked the kqueue event loop and stalled every live connection.
    static func classifyAcceptError(_ error: Int32) -> AcceptOutcome {
        switch error {
            case EAGAIN, EWOULDBLOCK:
                return .wouldBlock
            case EINTR, ECONNABORTED:
                return .retry
            case EMFILE, ENFILE:
                return .backoff  // fd exhaustion — the caller backs off without blocking its I/O
            default:
                return .stop  // EBADF / EINVAL or unrecoverable
        }
    }

    /// Reads up to `maxLength` bytes via `read`, or returns `nil` at end of stream.
    ///
    /// One allocation, never zero-filled, trimmed to the count `read` reports (no slice copy), per the
    /// CLAUDE.md allocation rules. `read` writes into the buffer and returns the byte count it
    /// produced; a zero-length read is end of stream.
    static func readBuffer(
        maxLength: Int,
        _ read: (UnsafeMutableRawBufferPointer) throws -> Int
    ) rethrows -> [UInt8]? {
        let bytes = try unsafe [UInt8](unsafeUninitializedCapacity: max(1, maxLength)) {
            buffer, filled in
            filled = try unsafe read(UnsafeMutableRawBufferPointer(buffer))
        }
        return bytes.isEmpty ? nil : bytes
    }
}
