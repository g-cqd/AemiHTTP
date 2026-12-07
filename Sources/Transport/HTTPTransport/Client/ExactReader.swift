//
//  ExactReader.swift
//  HTTPTransport
//
//  Reads exactly what a handshake reply holds off a stream connection, keeping any excess, so a
//  proxy reply's length is honoured byte for byte (a SOCKS5 reply's bound address, a CONNECT head).
//

/// Exact-length reads over a ``TransportConnection``, with the excess kept in ``pending``.
struct ExactReader {
    let connection: any TransportConnection
    /// Bytes received past what was asked for.
    private(set) var pending: [UInt8] = []

    init(connection: any TransportConnection) {
        self.connection = connection
    }

    /// Exactly `count` bytes; throws when the peer closes first.
    mutating func read(_ count: Int) async throws -> [UInt8] {
        while pending.count < count {
            try await fill()
        }
        let bytes = Array(pending.prefix(count))
        pending.removeFirst(count)
        return bytes
    }

    /// Everything through the first blank line (`CRLF CRLF`), at most `limit` bytes.
    mutating func readThroughBlankLine(limit: Int) async throws -> [UInt8] {
        let terminator: [UInt8] = [0x0D, 0x0A, 0x0D, 0x0A]
        var searched = 0
        while true {
            if pending.count >= 4 {
                for index in max(0, searched - 3) ... pending.count - 4
                where pending[index ..< index + 4].elementsEqual(terminator) {
                    let head = Array(pending.prefix(index + 4))
                    pending.removeFirst(index + 4)
                    return head
                }
                searched = pending.count
            }
            guard pending.count < limit else {
                throw TransportError.ioFailed("proxy reply head exceeds \(limit) bytes")
            }
            try await fill()
        }
    }

    private mutating func fill() async throws {
        guard let bytes = try await connection.receive(maxLength: 4_096), !bytes.isEmpty else {
            throw TransportError.ioFailed("proxy closed the connection during its handshake")
        }
        pending += bytes
    }
}
