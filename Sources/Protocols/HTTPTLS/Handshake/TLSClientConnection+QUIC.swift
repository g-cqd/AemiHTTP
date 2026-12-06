internal import Crypto

extension TLSClientConnection {
    /// Drains queued raw TLS handshake bytes (without TLS record framing) tagged with QUIC encryption
    /// level (`0` = Initial, `2` = Handshake) for transmission in QUIC `CRYPTO` frames (RFC 9001 §4).
    public mutating func drainQUICHandshakeFlights() -> [(level: Int, bytes: [UInt8])] {
        var out: [(level: Int, bytes: [UInt8])] = []
        swap(&out, &quicOutboundFlights)
        return out
    }

    /// Feeds raw TLS handshake bytes received inside a QUIC `CRYPTO` frame (RFC 9001 §4.1.3).
    public mutating func receiveQUICCrypto(
        _ bytes: [UInt8]
    ) async throws(TLSHandshakeError) -> [TLSClientEvent] {
        guard state != .closed, state != .idle else {
            throw .connectionClosed
        }
        var events: [TLSClientEvent] = []
        do {
            try await handle(.handshake(bytes), into: &events)
            return events
        }
        catch {
            throw fail(error)
        }
    }
}
