internal import HTTPCore

//
//  QUICPacketCodec+Retry.swift
//  HTTPQUIC
//
//  RFC 9000 §17.2.5: the Retry packet a server answers an Initial with to validate the client's
//  address, and the token the client's next Initial echoes. A Retry is not encrypted; its integrity
//  tag (RFC 9001 §5.8) binds it to the Destination Connection ID of the Initial it answers.
//

extension QUICPacketCodec {
    /// The connection IDs and token of a datagram that may open a server session.
    public struct NewInitial: Sendable, Equatable {
        /// The Destination Connection ID the client chose.
        public let destinationConnectionID: [UInt8]
        /// The client's Source Connection ID.
        public let sourceConnectionID: [UInt8]
        /// The token of the Initial: empty unless the client echoes a Retry's (§17.2.2).
        public let token: [UInt8]
    }

    /// Encodes a Retry to the client at `dcid`, from `scid`, carrying `token`, for the Initial sent
    /// to `originalDestinationConnectionID`.
    public static func encodeRetry(
        dcid: [UInt8],
        scid: [UInt8],
        token: [UInt8],
        originalDestinationConnectionID: [UInt8]
    ) throws(QUICProtocolError) -> [UInt8] {
        // Long header, fixed bit, type Retry (0b11); the low four bits are unused.
        var packet: [UInt8] = [0xF0]
        packet += [
            UInt8((version1 >> 24) & 0xFF),
            UInt8((version1 >> 16) & 0xFF),
            UInt8((version1 >> 8) & 0xFF),
            UInt8(version1 & 0xFF)
        ]
        packet.append(UInt8(dcid.count))
        packet += dcid
        packet.append(UInt8(scid.count))
        packet += scid
        packet += token
        packet += try QUICPacketProtection.retryIntegrityTag(
            originalDestinationConnectionID: originalDestinationConnectionID,
            retryPacketWithoutTag: packet
        )
        return packet
    }

    /// The connection IDs and token of `datagram` if it may open a session, or `nil` to ignore it.
    ///
    /// Only a QUIC v1 Initial in a datagram of at least 1,200 bytes (RFC 9000 §14.1), with a
    /// destination ID of 8 to 20 bytes (§7.2) and a source ID of at most 20 (§17.2), opens one.
    public static func newInitial(in datagram: [UInt8]) -> NewInitial? {
        guard datagram.count >= minimumInitialDatagramSize, datagram[0] & 0xF0 == 0xC0,
            datagram[1 ..< 5].elementsEqual([0, 0, 0, 1])
        else {
            return nil
        }
        let dcidLength = Int(datagram[5])
        guard (8 ... 20).contains(dcidLength) else {
            return nil
        }
        let scidLength = Int(datagram[6 + dcidLength])
        guard scidLength <= 20 else {
            return nil
        }
        let scidStart = 7 + dcidLength
        let tokenLengthStart = scidStart + scidLength
        let token = datagram.withUnsafeBytes { raw -> [UInt8]? in
            var reader = unsafe ByteReader(raw, startingAt: tokenLengthStart)
            guard let length = QUICVarint.decode(&reader), length <= UInt64(reader.remaining) else {
                return nil
            }
            let start = datagram.count - reader.remaining
            return Array(datagram[start ..< start + Int(length)])
        }
        guard let token else {
            return nil
        }
        return NewInitial(
            destinationConnectionID: Array(datagram[6 ..< 6 + dcidLength]),
            sourceConnectionID: Array(datagram[scidStart ..< tokenLengthStart]),
            token: token
        )
    }
}
