internal import HTTPCore
internal import HTTPTransport

#if canImport(Darwin)
    internal import Darwin
#elseif canImport(Glibc)
    internal import Glibc
#elseif canImport(Musl)
    internal import Musl
#endif

//
//  PortableQUICServerTransport+UDP.swift
//  HTTPQUIC
//
//  The POSIX UDP side of ``PortableQUICServerTransport``: binding, one-datagram receive and send,
//  peer-address decoding, and the CONNECTION_REFUSED answer to a refused Initial (RFC 9000 §5.2.2).
//  Callers reach the socket only through the transport's ``DescriptorGate``.
//

extension PortableQUICServerTransport {
    static func bindUDPSocket(host: String, port: UInt16) throws -> (Int32, UInt16) {
        var hints = unsafe addrinfo()
        #if canImport(Darwin)
            unsafe hints.ai_socktype = SOCK_DGRAM
        #else
            unsafe hints.ai_socktype = cInt32(SOCK_DGRAM)
        #endif
        unsafe hints.ai_family = host.contains(":") ? AF_INET6 : AF_INET
        unsafe hints.ai_flags = AI_PASSIVE
        var result: UnsafeMutablePointer<addrinfo>?
        let status = host.withCString { h in
            String(port).withCString { p in unsafe getaddrinfo(h, p, &hints, &result) }
        }
        guard status == 0, let info = unsafe result else {
            throw TransportError.bindFailed("UDP getaddrinfo failed for \(host):\(port)")
        }
        defer { unsafe freeaddrinfo(info) }

        let sock = unsafe socket(
            info.pointee.ai_family, info.pointee.ai_socktype, info.pointee.ai_protocol
        )
        guard sock >= 0 else {
            throw TransportError.bindFailed("UDP socket() failed (errno \(errno))")
        }
        var one: Int32 = 1
        _ = unsafe setsockopt(
            sock, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size)
        )
        guard unsafe bind(sock, info.pointee.ai_addr, info.pointee.ai_addrlen) == 0 else {
            let err = errno
            #if canImport(Darwin)
                _ = Darwin.close(sock)
            #elseif canImport(Glibc)
                _ = Glibc.close(sock)
            #elseif canImport(Musl)
                _ = Musl.close(sock)
            #endif
            throw TransportError.bindFailed("UDP bind(\(host):\(port)) failed (errno \(err))")
        }

        var bound = sockaddr_storage()
        var boundLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
        _ = withUnsafeMutablePointer(to: &bound) { ptr in
            unsafe ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                unsafe getsockname(sock, sa, &boundLen)
            }
        }
        let realizedPort: UInt16
        if bound.ss_family == sa_family_t(AF_INET) {
            let sin = withUnsafeBytes(of: &bound) { unsafe $0.load(as: sockaddr_in.self) }
            realizedPort = UInt16(bigEndian: sin.sin_port)
        }
        else {
            let sin6 = withUnsafeBytes(of: &bound) { unsafe $0.load(as: sockaddr_in6.self) }
            realizedPort = UInt16(bigEndian: sin6.sin6_port)
        }
        return (sock, realizedPort)
    }

    /// An Initial packet refusing the connection with `code` (RFC 9000 §5.2.2, §8.1.3), sealed
    /// with the Initial keys the client's Destination Connection ID derives (RFC 9001 §5.2).
    static func refusal(
        clientDCID: [UInt8],
        peerConnectionID: [UInt8],
        code: QUICTransportErrorCode = .connectionRefused
    ) -> [UInt8]? {
        let keys = QUICPacketProtection.initialProtectors(destinationConnectionID: clientDCID)
        let close = QUICFrame.connectionClose(
            isApplication: false,
            errorCode: code.rawValue,
            frameType: 0,
            reason: ""
        )
        return try? QUICPacketCodec.encodeInitial(
            dcid: peerConnectionID,
            scid: (0 ..< 8).map { _ in UInt8.random(in: 0 ... 255) },
            packetNumber: 0,
            frames: [close],
            protector: keys.server,
            minimumDatagramSize: 0
        )
    }

    /// One non-blocking `recvfrom(2)` into `buffer`, recording the sender in `storage`.
    static func receiveDatagram(
        _ fd: Int32,
        into buffer: inout [UInt8],
        from storage: inout sockaddr_storage,
        length: inout socklen_t
    ) -> Int {
        buffer.withUnsafeMutableBytes { raw in
            guard let base = raw.baseAddress else {
                return -1
            }
            return withUnsafeMutablePointer(to: &storage) { pointer in
                unsafe pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { address in
                    #if canImport(Darwin)
                        unsafe Darwin.recvfrom(fd, base, raw.count, 0, address, &length)
                    #elseif canImport(Glibc)
                        unsafe Glibc.recvfrom(fd, base, raw.count, 0, address, &length)
                    #elseif canImport(Musl)
                        unsafe Musl.recvfrom(fd, base, raw.count, 0, address, &length)
                    #endif
                }
            }
        }
    }

    static func sendUDP(fd: Int32, bytes: [UInt8], to addrBytes: [UInt8]) throws {
        guard fd >= 0 else { throw TransportError.closed }
        let sent: Int = bytes.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else {
                return 0
            }
            return addrBytes.withUnsafeBytes { aRaw in
                guard let aBase = aRaw.baseAddress else {
                    return -1
                }
                let sa = unsafe aBase.assumingMemoryBound(to: sockaddr.self)
                #if canImport(Darwin)
                    return unsafe Darwin.sendto(fd, base, raw.count, 0, sa, socklen_t(aRaw.count))
                #elseif canImport(Glibc)
                    return unsafe Glibc.sendto(fd, base, raw.count, 0, sa, socklen_t(aRaw.count))
                #elseif canImport(Musl)
                    return unsafe Musl.sendto(fd, base, raw.count, 0, sa, socklen_t(aRaw.count))
                #endif
            }
        }
        if sent < 0 {
            throw TransportError.ioFailed("UDP sendto failed (errno \(errno))")
        }
    }

    static func extractTransportAddress(storage: sockaddr_storage) -> TransportAddress {
        var copy = storage
        var hostBuf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        var port: UInt16 = 0
        if copy.ss_family == sa_family_t(AF_INET) {
            let sin = withUnsafeBytes(of: &copy) { unsafe $0.load(as: sockaddr_in.self) }
            port = UInt16(bigEndian: sin.sin_port)
            var addr = sin.sin_addr
            _ = unsafe inet_ntop(AF_INET, &addr, &hostBuf, socklen_t(hostBuf.count))
        }
        else {
            let sin6 = withUnsafeBytes(of: &copy) { unsafe $0.load(as: sockaddr_in6.self) }
            port = UInt16(bigEndian: sin6.sin6_port)
            var addr = sin6.sin6_addr
            _ = unsafe inet_ntop(AF_INET6, &addr, &hostBuf, socklen_t(hostBuf.count))
        }
        let host = hostBuf.withUnsafeBufferPointer { buf in
            let len = unsafe buf.firstIndex(of: 0) ?? buf.count
            return unsafe String(
                decoding: buf.prefix(len).map { UInt8(bitPattern: $0) }, as: Unicode.UTF8.self
            )
        }
        return TransportAddress(host: host, port: port)
    }
}
