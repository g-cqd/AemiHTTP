//
//  POSIXFDTransfer.swift
//  HTTPTransport
//
//  POSIX.1-2017 `SCM_RIGHTS` ancillary-data file descriptor passing over `AF_UNIX` stream/datagram
//  sockets, enabling zero-dropped-SYN rolling binary upgrades across worker generations on both
//  macOS and Linux (unlike closing & rebinding `SO_REUSEPORT`, the kernel accept queue on the
//  passed listening descriptor is never torn down).
//

#if canImport(Darwin)
    internal import Darwin
#elseif canImport(Glibc)
    internal import Glibc
#elseif canImport(Musl)
    internal import Musl
#endif

/// Sends and receives file descriptors over an `AF_UNIX` socket via `SCM_RIGHTS` (RFC 3542 / POSIX.1-2017).
public enum POSIXFDTransfer: Sendable {
    #if canImport(Darwin) || canImport(Glibc) || canImport(Musl)
        /// Platform-accurate `CMSG_ALIGN`: 4 bytes on Darwin (`__DARWIN_ALIGN32`), `sizeof(size_t)` on Linux/glibc.
        private static func alignedControlSize(_ length: Int) -> Int {
            #if canImport(Darwin)
                let align = MemoryLayout<UInt32>.size
            #else
                let align = MemoryLayout<Int>.size
            #endif
            return (length + align - 1) & ~(align - 1)
        }

        private static func withFDMessage<R>(
            initialByte: UInt8,
            _ body: (
                _ msg: inout msghdr,
                _ ctrlBase: UnsafeMutableRawPointer,
                _ cmsgHeaderSize: Int,
                _ payloadSize: Int
            ) -> R
        ) -> R? {
            var payloadByte = initialByte
            let cmsgHeaderSize = alignedControlSize(MemoryLayout<cmsghdr>.size)
            let payloadSize = MemoryLayout<Int32>.size
            let totalControlSpace = cmsgHeaderSize + alignedControlSize(payloadSize)
            var controlBuffer = [UInt8](repeating: 0, count: totalControlSpace)

            return withUnsafeMutableBytes(of: &payloadByte) { dataBuf in
                controlBuffer.withUnsafeMutableBytes { ctrlBuf in
                    guard let ctrlBase = ctrlBuf.baseAddress else {
                        return nil
                    }
                    var iov = unsafe iovec(iov_base: dataBuf.baseAddress, iov_len: 1)
                    return withUnsafeMutablePointer(to: &iov) { iovPtr in
                        var msg = unsafe msghdr()
                        unsafe msg.msg_iov = iovPtr
                        unsafe msg.msg_iovlen = 1
                        unsafe msg.msg_control = ctrlBase
                        #if canImport(Darwin)
                            unsafe msg.msg_controllen = socklen_t(totalControlSpace)
                        #else
                            // `msg_controllen` is `size_t` on glibc and `socklen_t` on musl.
                            unsafe msg.msg_controllen = .init(totalControlSpace)
                        #endif
                        return unsafe body(&msg, ctrlBase, cmsgHeaderSize, payloadSize)
                    }
                }
            }
        }

        /// Sends `descriptor` over the connected `AF_UNIX` socket `channelFD` using `SCM_RIGHTS` (retrying `EINTR`).
        public static func send(
            descriptor: Int32,
            over channelFD: Int32
        ) throws(TransportError) {
            let sent: Int =
                unsafe withFDMessage(initialByte: 0x52) {
                    msg, ctrlBase, cmsgHeaderSize, payloadSize in
                    var header = cmsghdr()
                    header.cmsg_level = SOL_SOCKET
                    header.cmsg_type = Int32(SCM_RIGHTS)
                    #if canImport(Darwin)
                        header.cmsg_len = socklen_t(cmsgHeaderSize + payloadSize)
                    #else
                        // `cmsg_len` is `size_t` on glibc and `socklen_t` on musl.
                        header.cmsg_len = .init(cmsgHeaderSize + payloadSize)
                    #endif
                    unsafe ctrlBase.copyMemory(from: &header, byteCount: MemoryLayout<cmsghdr>.size)
                    var fdValue = descriptor
                    unsafe ctrlBase.advanced(by: cmsgHeaderSize)
                        .copyMemory(from: &fdValue, byteCount: payloadSize)
                    while true {
                        let n = unsafe sendmsg(channelFD, &msg, 0)
                        if n < 0, errno == EINTR { continue }
                        return n
                    }
                } ?? -1
            guard sent > 0 else {
                throw .ioFailed("SCM_RIGHTS sendmsg failed: errno \(errno)")
            }
        }

        /// Receives a file descriptor from `channelFD` via `SCM_RIGHTS` with `FD_CLOEXEC` enforced (CWE-403)
        /// and automatic `EINTR` retry.
        public static func receive(from channelFD: Int32) throws(TransportError) -> Int32 {
            let result: (received: Int, fd: Int32?) =
                unsafe withFDMessage(initialByte: 0) {
                    msg, ctrlBase, cmsgHeaderSize, payloadSize in
                    #if canImport(Glibc)
                        let recvFlags = Int32(MSG_CMSG_CLOEXEC)
                    #else
                        let recvFlags: Int32 = 0
                    #endif
                    var n: Int = -1
                    while true {
                        n = unsafe recvmsg(channelFD, &msg, recvFlags)
                        if n < 0, errno == EINTR { continue }
                        break
                    }
                    let controlLen = unsafe Int(msg.msg_controllen)
                    guard n > 0, controlLen >= cmsgHeaderSize + payloadSize else {
                        return (n, nil)
                    }
                    let header = unsafe ctrlBase.load(as: cmsghdr.self)
                    guard header.cmsg_level == SOL_SOCKET, header.cmsg_type == SCM_RIGHTS else {
                        return (n, nil)
                    }
                    let fd = unsafe ctrlBase.advanced(by: cmsgHeaderSize)
                        .loadUnaligned(as: Int32.self)
                    return (n, fd)
                } ?? (-1, nil)
            guard result.received > 0, let fd = result.fd, fd >= 0 else {
                throw .ioFailed("SCM_RIGHTS recvmsg failed: errno \(errno)")
            }
            #if canImport(Darwin)
                _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
            #endif
            return fd
        }

        /// Configures an inherited or `SCM_RIGHTS`-received listening socket for non-blocking I/O
        /// and reads its currently bound TCP port (or `0` for `AF_UNIX`).
        static func adoptListenSocket(
            _ descriptor: Int32
        ) throws(TransportError) -> (descriptor: Int32, port: UInt16) {
            guard descriptor >= 0 else {
                throw .bindFailed("invalid inherited listen descriptor \(descriptor)")
            }
            POSIXSocket.setNonBlocking(descriptor)
            #if canImport(Darwin)
                var one: Int32 = 1
                _ = unsafe setsockopt(
                    descriptor, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size)
                )
            #endif
            let port = POSIXSocket.readBoundEndpoint(of: descriptor)?.port ?? 0
            return (descriptor, port)
        }
    #endif
}
