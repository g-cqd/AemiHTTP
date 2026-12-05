//
//  TCPClientConnector.swift
//  HTTPTransport
//
//  The outbound half of the POSIX backbones: resolves a host (getaddrinfo, off the cooperative pool),
//  opens a non-blocking TCP socket per candidate address, completes the RFC 9293 three-way handshake
//  on the shared readiness loop (kqueue on Darwin, epoll on Linux), and hands the connected
//  descriptor to the same ``TransportConnection`` the server path uses — so client and server share
//  one audited send/receive core.
//
//  Cancellation of the connecting task closes the in-flight descriptor through the loop, which
//  resumes the parked writability waiter; callers bound connect latency by cancelling (timeouts).
//
//  Standards: getaddrinfo()/socket()/connect()/getsockopt(SO_ERROR) per POSIX.1-2017; TCP (RFC 9293)
//  over IPv4 (RFC 791) / IPv6 (RFC 4291).
//

internal import HTTPConcurrency
internal import Synchronization

#if canImport(Darwin)
    internal import Darwin
#elseif canImport(Glibc)
    internal import Glibc
#endif

/// Opens outbound TCP connections on the shared client readiness loops.
public enum TCPClientConnector {
    #if canImport(Darwin)
        typealias Loop = KqueueEventLoop
    #else
        typealias Loop = EpollEventLoop
    #endif

    /// One resolved candidate address (family + socket address bytes + parsed numeric IP).
    struct Candidate: Sendable {
        let family: Int32
        let socketType: Int32
        let proto: Int32
        let address: [UInt8]
        let ip: IPAddress?
    }

    private static let loops: [Loop]? = {
        let count = max(1, min(4, Int(sysconf(Int32(_SC_NPROCESSORS_ONLN))) / 2))
        var created: [Loop] = []
        for _ in 0 ..< count {
            guard let loop = try? Loop() else {
                return created.isEmpty ? nil : created
            }
            loop.start()
            created.append(loop)
        }
        return created
    }()
    private static let nextLoop = Atomic<Int>(0)
    private static let nextID = Atomic<UInt64>(1 << 62)
    /// Bounded offload pool for blocking `getaddrinfo(3)` DNS lookups (`AemiRuntime.BlockingOffloadPool`),
    /// replacing an unbounded concurrent GCD queue with bounded worker threads and cancellation support.
    private static let resolverPool = BlockingOffloadPool(width: 4, maxDepth: 256)

    /// Connects to `host:port`, racing candidate addresses with RFC 8305 Happy Eyeballs v2
    /// (`250 ms` connection attempt delay) so a blackholed IPv6 or IPv4 address never stalls the
    /// whole connect on the OS TCP SYN timeout (~75 s).
    ///
    /// When `addressFilter` is supplied, every resolved IP address is tested against it *after* DNS
    /// resolution and *before* `connect(2)`, eliminating DNS-rebinding TOCTOU windows (CWE-918).
    ///
    /// - Throws: ``TransportError/bindFailed(_:)`` when resolution fails, ``TransportError/ioFailed(_:)``
    ///   when every candidate is refused or fails, and `CancellationError` when cancelled.
    public static func connect(
        host: String,
        port: UInt16,
        addressFilter: (@Sendable (IPAddress) -> Bool)? = nil
    ) async throws -> any TransportConnection {
        guard let loops, !loops.isEmpty else {
            throw TransportError.ioFailed("no client event loop available")
        }
        let allCandidates = Self.interleaveFamilies(try await resolve(host: host, port: port))
        var candidates: [Candidate] = []
        candidates.reserveCapacity(allCandidates.count)
        for candidate in allCandidates {
            if let addressFilter {
                guard let ip = candidate.ip, addressFilter(ip) else {
                    continue
                }
            }
            candidates.append(candidate)
        }
        guard !candidates.isEmpty else {
            let reason =
                addressFilter == nil ? "no address for \(host)" : "address refused by policy"
            throw TransportError.ioFailed("connect \(host):\(port) failed: \(reason)")
        }
        let winner = try await raceCandidates(candidates, host: host, port: port, loops: loops)
        let id = TransportConnectionID(nextID.wrappingAdd(1, ordering: .relaxed).oldValue)
        let peer = TransportAddress(host: host, port: port)
        #if canImport(Darwin)
            return POSIXKqueueConnection(
                id: id,
                descriptor: winner.fd,
                peer: peer,
                eventLoop: winner.loop
            )
        #else
            return POSIXEpollConnection(
                id: id,
                descriptor: winner.fd,
                peer: peer,
                eventLoop: winner.loop
            )
        #endif
    }

    /// RFC 8305 §5 Happy Eyeballs v2 staggered race: candidate `i` starts after `250 ms * i`
    /// (capped at 6 candidates) so candidate `0` gets a clean 250 ms head start, and if it stalls
    /// (for example, blackholed IPv6), candidate `1` (the alternate address family via ``interleaveFamilies(_:)``)
    /// wins immediately; all losing tasks are cancelled and any late-winning fds are closed cleanly.
    private static func raceCandidates(
        _ candidates: [Candidate],
        host: String,
        port: UInt16,
        loops: [Loop]
    ) async throws -> (fd: Int32, loop: Loop) {
        if candidates.count == 1 {
            let index = nextLoop.wrappingAdd(1, ordering: .relaxed).oldValue
            let loop = loops[abs(index) % loops.count]
            let fd = try await open(candidates[0], on: loop)
            return (fd, loop)
        }
        let limited = Array(candidates.prefix(6))
        return try await withThrowingTaskGroup(of: Result<(Int32, Loop), any Error>.self) { group in
            for (rank, candidate) in limited.enumerated() {
                let loopIdx = nextLoop.wrappingAdd(1, ordering: .relaxed).oldValue
                let loop = loops[abs(loopIdx) % loops.count]
                group.addTask {
                    await attemptCandidate(candidate, rank: rank, on: loop)
                }
            }
            var winner: (Int32, Loop)?
            var lastError = "no address for \(host)"
            for try await outcome in group {
                switch outcome {
                    case .success(let pair):
                        if winner == nil {
                            winner = pair
                            group.cancelAll()
                        }
                        else {
                            pair.1.closeDescriptor(pair.0)
                        }
                    case .failure(let error):
                        lastError = "\(error)"
                }
            }
            if let winner {
                return winner
            }
            throw TransportError.ioFailed("connect \(host):\(port) failed: \(lastError)")
        }
    }

    private static func attemptCandidate(
        _ candidate: Candidate,
        rank: Int,
        on loop: Loop
    ) async -> Result<(Int32, Loop), any Error> {
        if rank > 0 {
            do {
                try await Task.sleep(for: .milliseconds(250 * rank))
            }
            catch {
                return .failure(error)
            }
        }
        do {
            let fd = try await open(candidate, on: loop)
            return .success((fd, loop))
        }
        catch {
            return .failure(error)
        }
    }

    /// Resolves `host` with `getaddrinfo(3)` on ``resolverPool`` (blocking work off the
    /// cooperative pool, bounded thread width, cancellation-aware).
    static func resolve(host: String, port: UInt16) async throws -> [Candidate] {
        try await resolverPool.run {
            try resolveBlocking(host: host, port: port).get()
        }
    }

    private static func resolveBlocking(
        host: String, port: UInt16
    ) -> Result<[Candidate], any Error> {
        var hints = unsafe addrinfo()
        unsafe hints.ai_family = AF_UNSPEC
        #if canImport(Darwin)
            unsafe hints.ai_socktype = SOCK_STREAM
        #else
            unsafe hints.ai_socktype = Int32(SOCK_STREAM.rawValue)
        #endif
        var resolved: UnsafeMutablePointer<addrinfo>?
        let status = unsafe getaddrinfo(host, String(port), &hints, &resolved)
        guard status == 0, let first = unsafe resolved else {
            return .failure(TransportError.bindFailed("getaddrinfo(\(host)) failed (\(status))"))
        }
        defer { unsafe freeaddrinfo(resolved) }
        var candidates: [Candidate] = []
        var cursor: UnsafeMutablePointer<addrinfo>? = unsafe first
        while let node = unsafe cursor {
            let length = Int(unsafe node.pointee.ai_addrlen)
            if let address = unsafe node.pointee.ai_addr, length > 0 {
                let family = unsafe node.pointee.ai_family
                let bytes = unsafe [UInt8](UnsafeRawBufferPointer(start: address, count: length))
                let ip = unsafe Self.extractIPAddress(from: address, length: length, family: family)
                candidates.append(
                    Candidate(
                        family: family,
                        socketType: unsafe node.pointee.ai_socktype,
                        proto: unsafe node.pointee.ai_protocol,
                        address: bytes,
                        ip: ip
                    )
                )
            }
            unsafe cursor = node.pointee.ai_next
        }
        return .success(candidates)
    }

    /// Opens a non-blocking socket for `candidate` and completes its connect on `loop`.
    private static func open(_ candidate: Candidate, on loop: Loop) async throws -> Int32 {
        let fd = socket(candidate.family, candidate.socketType, candidate.proto)
        guard fd >= 0 else {
            throw TransportError.ioFailed("socket() errno \(errno)")
        }
        POSIXSocket.setNoSIGPIPE(fd)
        POSIXSocket.setNonBlocking(fd)
        POSIXSocket.setNoDelay(fd)
        let started = candidate.address.withUnsafeBytes { raw -> Int32 in
            guard let base = raw.baseAddress else {
                return -1
            }
            return unsafe systemConnect(fd, base, socklen_t(raw.count))
        }
        if started == 0 {
            return fd
        }
        guard errno == EINPROGRESS || errno == EINTR else {
            let captured = errno
            close(fd)
            throw TransportError.ioFailed("connect() errno \(captured)")
        }
        try await waitConnected(fd, on: loop)
        return fd
    }

    /// Parks until `fd` is writable (the connect settled), then reads its `SO_ERROR`.
    private static func waitConnected(_ fd: Int32, on loop: Loop) async throws {
        let closed = Atomic<Bool>(false)
        try await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                if !loop.waitWritable(fd, { continuation.resume() }) {
                    continuation.resume()
                }
            }
            if closed.load(ordering: .acquiring) {
                throw CancellationError()
            }
        } onCancel: {
            if !closed.exchange(true, ordering: .acquiringAndReleasing) {
                loop.closeDescriptor(fd)
            }
        }
        var socketError: Int32 = 0
        var length = socklen_t(MemoryLayout<Int32>.size)
        let read = unsafe getsockopt(fd, SOL_SOCKET, SO_ERROR, &socketError, &length)
        guard read == 0, socketError == 0 else {
            if !closed.exchange(true, ordering: .acquiringAndReleasing) {
                loop.closeDescriptor(fd)
            }
            throw TransportError.ioFailed("connect() failed (SO_ERROR \(socketError))")
        }
    }

    /// Extracts an ``IPAddress`` from a resolved `sockaddr_in` / `sockaddr_in6` (folding IPv4-mapped
    /// IPv6 onto `.v4`) so address-policy checks run on the exact bytes handed to `connect(2)`.
    private static func extractIPAddress(
        from address: UnsafePointer<sockaddr>,
        length: Int,
        family: Int32
    ) -> IPAddress? {
        if family == AF_INET, length >= MemoryLayout<sockaddr_in>.size {
            let sin = unsafe UnsafeRawPointer(address).loadUnaligned(as: sockaddr_in.self)
            return .v4(UInt32(bigEndian: sin.sin_addr.s_addr))
        }
        if family == AF_INET6, length >= MemoryLayout<sockaddr_in6>.size {
            let sin6 = unsafe UnsafeRawPointer(address).loadUnaligned(as: sockaddr_in6.self)
            var raw = sin6.sin6_addr
            return withUnsafeBytes(of: &raw) { buf in
                var high: UInt64 = 0
                var low: UInt64 = 0
                for i in 0 ..< 8 { high = (high << 8) | UInt64(unsafe buf[i]) }
                for i in 8 ..< 16 { low = (low << 8) | UInt64(unsafe buf[i]) }
                if high == 0, low >> 32 == 0xffff {
                    return .v4(UInt32(truncatingIfNeeded: low))
                }
                return .v6(high: high, low: low)
            }
        }
        return nil
    }

    /// RFC 8305 §4 Happy Eyeballs candidate interleaving: alternates IPv6 and IPv4 addresses so a
    /// blackholed address family is followed immediately by the alternate family rather than
    /// stalling through every address of the broken family first.
    static func interleaveFamilies(_ candidates: [Candidate]) -> [Candidate] {
        var v6: [Candidate] = []
        var v4: [Candidate] = []
        var other: [Candidate] = []
        for candidate in candidates {
            if candidate.family == AF_INET6 {
                v6.append(candidate)
            }
            else if candidate.family == AF_INET {
                v4.append(candidate)
            }
            else {
                other.append(candidate)
            }
        }
        guard !v6.isEmpty, !v4.isEmpty else {
            return candidates
        }
        var ordered: [Candidate] = []
        ordered.reserveCapacity(candidates.count)
        let pairs = max(v6.count, v4.count)
        for i in 0 ..< pairs {
            if i < v6.count { ordered.append(v6[i]) }
            if i < v4.count { ordered.append(v4[i]) }
        }
        ordered.append(contentsOf: other)
        return ordered
    }

    /// Connects to a local UNIX-domain stream socket (`AF_UNIX`, POSIX.1-2017) for talking to
    /// local reverse-proxy upstreams, systemd/Docker sockets, or IPC HTTP daemons.
    public static func connectUnix(path: String) async throws -> any TransportConnection {
        guard let loops, !loops.isEmpty else {
            throw TransportError.ioFailed("no client event loop available")
        }
        let pathBytes = Array(path.utf8)
        var addr = sockaddr_un()
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path) - 1
        guard !pathBytes.isEmpty, pathBytes.count <= maxLen else {
            throw TransportError.bindFailed("unix socket path length invalid")
        }
        addr.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &addr.sun_path) { buf in
            for i in 0 ..< pathBytes.count {
                unsafe buf[i] = pathBytes[i]
            }
        }
        let rawAddress = withUnsafeBytes(of: &addr) { unsafe Array($0) }
        #if canImport(Darwin)
            let streamType = SOCK_STREAM
        #else
            let streamType = Int32(SOCK_STREAM.rawValue)
        #endif
        let candidate = Candidate(
            family: AF_UNIX,
            socketType: streamType,
            proto: 0,
            address: rawAddress,
            ip: nil
        )
        let loopIndex = nextLoop.wrappingAdd(1, ordering: .relaxed).oldValue
        let loop = loops[abs(loopIndex) % loops.count]
        let fd = try await open(candidate, on: loop)
        let id = TransportConnectionID(nextID.wrappingAdd(1, ordering: .relaxed).oldValue)
        let peer = TransportAddress(host: path, port: 0)
        #if canImport(Darwin)
            return POSIXKqueueConnection(id: id, descriptor: fd, peer: peer, eventLoop: loop)
        #else
            return POSIXEpollConnection(id: id, descriptor: fd, peer: peer, eventLoop: loop)
        #endif
    }

    /// `connect(2)`, named so the call does not resolve to ``connect(host:port:)``.
    private static func systemConnect(
        _ fd: Int32, _ address: UnsafeRawPointer, _ length: socklen_t
    ) -> Int32 {
        #if canImport(Darwin)
            unsafe Darwin.connect(fd, address.assumingMemoryBound(to: sockaddr.self), length)
        #else
            unsafe Glibc.connect(fd, address.assumingMemoryBound(to: sockaddr.self), length)
        #endif
    }
}
