internal import Foundation
internal import Synchronization

#if canImport(Darwin)
    import Darwin
#elseif canImport(Glibc)
    import Glibc
#endif

//
//  LossyUDPRelay.swift
//  HTTPTestSupport
//
//  A loopback UDP relay between one client and a server, dropping the datagrams a test chooses:
//  the way to prove that a QUIC endpoint recovers from loss on a real handshake. It runs on its
//  own thread, since it blocks in poll(2); call `stop()` when done.
//

/// Relays UDP datagrams between a client and `127.0.0.1:upstreamPort`, dropping chosen ones.
public final class LossyUDPRelay: Sendable {
    /// Which way a datagram travels.
    public enum Direction: Sendable {
        case toServer
        case toClient
    }

    /// Decides whether a datagram is dropped, from its direction, its index among the datagrams
    /// of that direction (0-based), and its bytes.
    public typealias DropRule = @Sendable (Direction, _ index: Int, _ datagram: [UInt8]) -> Bool

    private struct State {
        var client: sockaddr_in?
        var toServer = 0
        var toClient = 0
        var dropped = 0
        var running = true
    }

    /// The loopback port clients send to.
    public let port: UInt16
    private let front: Int32
    private let back: Int32
    private let state = Mutex(State())
    private let drop: DropRule

    /// Binds the relay and starts forwarding; `drop` picks the datagrams to lose.
    public init(upstreamPort: UInt16, drop: @escaping DropRule) throws {
        let front = try Self.socketBound(to: 0)
        let back = try Self.socketBound(to: 0)
        var upstream = Self.loopback(port: upstreamPort)
        let connected = unsafe Self.withSockaddr(&upstream) { unsafe connect(back, $0, $1) }
        guard connected == 0 else {
            close(front)
            close(back)
            throw RelayError.socket("connect", errno)
        }
        self.front = front
        self.back = back
        port = try Self.boundPort(of: front)
        self.drop = drop
        let relay = self
        Thread.detachNewThread { relay.run() }
    }

    /// How many datagrams were dropped so far.
    public var droppedCount: Int { state.withLock(\.dropped) }

    /// Stops forwarding and closes the sockets once the relay thread notices.
    public func stop() {
        state.withLock { $0.running = false }
    }

    deinit {
        close(front)
        close(back)
    }

    private func run() {
        var buffer = [UInt8](repeating: 0, count: 65_535)
        while state.withLock(\.running) {
            var fds = [pollfd(fd: front, events: Int16(POLLIN), revents: 0)]
            fds.append(pollfd(fd: back, events: Int16(POLLIN), revents: 0))
            let ready = unsafe poll(&fds, nfds_t(fds.count), 20)
            guard ready > 0 else {
                continue
            }
            if fds[0].revents & Int16(POLLIN) != 0 { forwardFromClient(&buffer) }
            if fds[1].revents & Int16(POLLIN) != 0 { forwardFromServer(&buffer) }
        }
    }

    private func forwardFromClient(_ buffer: inout [UInt8]) {
        var from = sockaddr_in()
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let count = buffer.withUnsafeMutableBytes { raw in
            unsafe Self.withSockaddr(&from) { address, _ in
                unsafe recvfrom(front, raw.baseAddress, raw.count, 0, address, &length)
            }
        }
        guard count > 0 else {
            return
        }
        let index = state.withLock { st in
            st.client = from
            st.toServer += 1
            return st.toServer - 1
        }
        if drop(.toServer, index, Array(buffer[0 ..< count])) {
            state.withLock { $0.dropped += 1 }
            return
        }
        _ = buffer.withUnsafeBytes { raw in unsafe send(back, raw.baseAddress, count, 0) }
    }

    private func forwardFromServer(_ buffer: inout [UInt8]) {
        let count = buffer.withUnsafeMutableBytes { raw in
            unsafe recv(back, raw.baseAddress, raw.count, 0)
        }
        guard count > 0 else {
            return
        }
        let datagram = Array(buffer[0 ..< count])
        let (client, index) = state.withLock { st in
            st.toClient += 1
            return (st.client, st.toClient - 1)
        }
        guard var client else {
            return
        }
        if drop(.toClient, index, datagram) {
            state.withLock { $0.dropped += 1 }
            return
        }
        _ = datagram.withUnsafeBytes { raw in
            unsafe Self.withSockaddr(&client) {
                unsafe sendto(front, raw.baseAddress, raw.count, 0, $0, $1)
            }
        }
    }

    private enum RelayError: Error {
        case socket(String, Int32)
    }

    private static func loopback(port: UInt16) -> sockaddr_in {
        var address = sockaddr_in()
        #if canImport(Darwin)
            address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        #endif
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        address.sin_addr = in_addr(s_addr: unsafe inet_addr("127.0.0.1"))
        return address
    }

    private static func socketBound(to port: UInt16) throws -> Int32 {
        #if canImport(Darwin)
            let descriptor = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        #else
            let descriptor = socket(AF_INET, Int32(SOCK_DGRAM.rawValue), Int32(IPPROTO_UDP))
        #endif
        guard descriptor >= 0 else {
            throw RelayError.socket("socket", errno)
        }
        var address = loopback(port: port)
        let bound = unsafe withSockaddr(&address) { unsafe bind(descriptor, $0, $1) }
        guard bound == 0 else {
            close(descriptor)
            throw RelayError.socket("bind", errno)
        }
        return descriptor
    }

    private static func boundPort(of descriptor: Int32) throws -> UInt16 {
        var address = sockaddr_in()
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let named = unsafe withSockaddr(&address) { pointer, _ in
            unsafe getsockname(descriptor, pointer, &length)
        }
        guard named == 0 else {
            throw RelayError.socket("getsockname", errno)
        }
        return UInt16(bigEndian: address.sin_port)
    }

    /// Runs `body` with `address` as the `sockaddr` pointer and length the socket calls take.
    private static func withSockaddr<Result>(
        _ address: inout sockaddr_in,
        _ body: (UnsafeMutablePointer<sockaddr>, socklen_t) -> Result
    ) -> Result {
        withUnsafeMutablePointer(to: &address) { pointer in
            unsafe pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                unsafe body($0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
    }
}
