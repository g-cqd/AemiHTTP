internal import AemiRuntime
internal import Crypto
internal import Dispatch
internal import HTTPCore
internal import HTTPQUIC
internal import HTTPTLS
internal import HTTPTLSRSA
internal import HTTPTransport
internal import Synchronization

#if canImport(Darwin)
    internal import Darwin
#elseif canImport(Glibc)
    internal import Glibc
#elseif canImport(Musl)
    internal import Musl
#endif

extension PortableQUICClientConnection {
    static func openConnectedUDPSocket(
        host: String, port: UInt16, addressFilter: (@Sendable (IPAddress) -> Bool)? = nil
    ) throws -> Int32 {
        var hints = unsafe addrinfo()
        #if canImport(Darwin)
            unsafe hints.ai_socktype = SOCK_DGRAM
        #else
            unsafe hints.ai_socktype = cInt32(SOCK_DGRAM)
        #endif
        unsafe hints.ai_family = AF_UNSPEC
        var result: UnsafeMutablePointer<addrinfo>?
        let status = host.withCString { h in
            String(port)
                .withCString { p in
                    unsafe getaddrinfo(h, p, &hints, &result)
                }
        }
        guard status == 0, let first = unsafe result else {
            throw TransportError.ioFailed("UDP DNS resolution failed for \(host):\(port)")
        }
        defer { unsafe freeaddrinfo(first) }
        var rejectedByFilter = false
        // Try IPv4 first, then IPv6 (avoids UDP `connect(::1)` silently succeeding against an IPv4-only listener).
        for preferredFamily in [AF_INET, AF_INET6] {
            var cur: UnsafeMutablePointer<addrinfo>? = unsafe first
            while let info = unsafe cur {
                let family = unsafe info.pointee.ai_family
                if family == preferredFamily,
                    let sa = unsafe info.pointee.ai_addr
                {
                    let saLen = Int(unsafe info.pointee.ai_addrlen)
                    if let addressFilter {
                        guard
                            let ip = unsafe Self.extractIPAddress(
                                from: sa, length: saLen, family: family
                            ),
                            addressFilter(ip)
                        else {
                            rejectedByFilter = true
                            unsafe cur = info.pointee.ai_next
                            continue
                        }
                    }
                    let sock = socket(
                        family,
                        unsafe info.pointee.ai_socktype,
                        unsafe info.pointee.ai_protocol
                    )
                    if sock >= 0 {
                        if unsafe connect(sock, sa, unsafe info.pointee.ai_addrlen) == 0 {
                            Self.tuneUDPSocketBuffers(sock)
                            return sock
                        }
                        _ = Self.closeDescriptor(sock)
                    }
                }
                unsafe cur = info.pointee.ai_next
            }
        }
        if rejectedByFilter {
            throw TransportError.ioFailed(
                "UDP connect \(host):\(port) failed: address refused by policy"
            )
        }
        throw TransportError.ioFailed("UDP connect failed for \(host):\(port)")
    }

    /// Best-effort raise of UDP socket receive/send buffers so loopback and high-BDP bursts do not
    /// overflow the small OS default (typically ~42 KiB on Darwin).
    private static func tuneUDPSocketBuffers(_ sock: Int32) {
        let len = socklen_t(MemoryLayout<Int32>.size)
        for option in [SO_RCVBUF, SO_SNDBUF] {
            for target: Int32 in [4 * 1_024 * 1_024, 2 * 1_024 * 1_024, 1_024 * 1_024] {
                var size = target
                if unsafe setsockopt(sock, SOL_SOCKET, option, &size, len) == 0 {
                    break
                }
            }
        }
    }

    static func extractIPAddress(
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

    func transmit(_ bytes: [UInt8]) throws {
        let sent = gate.withOpen { fd in
            bytes.withUnsafeBytes { raw -> Int in
                guard let base = raw.baseAddress else {
                    return 0
                }
                #if canImport(Darwin)
                    return unsafe Darwin.send(fd, base, raw.count, 0)
                #elseif canImport(Glibc)
                    return unsafe Glibc.send(fd, base, raw.count, 0)
                #elseif canImport(Musl)
                    return unsafe Musl.send(fd, base, raw.count, 0)
                #endif
            }
        }
        guard let sent else {
            throw TransportError.closed
        }
        if sent < 0 {
            throw TransportError.ioFailed("UDP send failed (errno \(errno))")
        }
    }

    static func closeDescriptor(_ fd: Int32) -> Int32 {
        #if canImport(Darwin)
            return Darwin.close(fd)
        #elseif canImport(Glibc)
            return Glibc.close(fd)
        #elseif canImport(Musl)
            return Musl.close(fd)
        #endif
    }
}
