//
//  QUICPacketCodec.swift
//  HTTPQUIC
//
//  RFC 9000 §17 + RFC 9001 §5.4 — QUIC v1 Long Header (Initial, Handshake, Retry) and Short Header
//  (1-RTT) packet encoding & decoding with AEAD + header protection, including coalesced UDP
//  datagrams (RFC 9000 §12.2).
//

internal import HTTPCore

/// Encodes and decodes protected QUIC v1 packets (RFC 9000 §17, RFC 9001 §5.4).
public enum QUICPacketCodec {
    /// The smallest UDP payload a client's ack-eliciting Initial may travel in (RFC 9000 §14.1).
    public static let minimumInitialDatagramSize = 1_200

    /// QUIC version 1 wire identifier (`0x00000001`).
    public static let version1: UInt32 = 0x0000_0001

    /// Encodes a protected QUIC v1 Initial packet (padded to `minimumDatagramSize`, such as 1200 bytes per RFC 9000
    /// §14.1).
    public static func encodeInitial(
        dcid: [UInt8],
        scid: [UInt8],
        token: [UInt8] = [],
        packetNumber: UInt64,
        frames: [QUICFrame],
        protector: QUICPacketProtection,
        minimumDatagramSize: Int = minimumInitialDatagramSize
    ) throws(QUICProtocolError) -> [UInt8] {
        let pnLen = packetNumberLength(packetNumber)
        var prefix = buildLongPrefix(firstByte: 0xC0 | UInt8(pnLen - 1), dcid: dcid, scid: scid)
        QUICVarint.encode(UInt64(token.count), into: &prefix)
        prefix.append(contentsOf: token)
        var payload = encodeFrames(frames, pnLen: pnLen)
        let approxTotal = prefix.count + 2 + pnLen + payload.count + 16
        if minimumDatagramSize > approxTotal {
            payload.append(contentsOf: repeatElement(0, count: minimumDatagramSize - approxTotal))
        }
        return try sealLongHeader(
            prefix: prefix,
            packetNumber: packetNumber,
            pnLen: pnLen,
            payload: payload,
            protector: protector
        )
    }

    /// Encodes a protected QUIC v1 Handshake packet (Long Header type `0x02`).
    public static func encodeHandshake(
        dcid: [UInt8],
        scid: [UInt8],
        packetNumber: UInt64,
        frames: [QUICFrame],
        protector: QUICPacketProtection
    ) throws(QUICProtocolError) -> [UInt8] {
        let pnLen = packetNumberLength(packetNumber)
        let prefix = buildLongPrefix(firstByte: 0xE0 | UInt8(pnLen - 1), dcid: dcid, scid: scid)
        let payload = encodeFrames(frames, pnLen: pnLen)
        return try sealLongHeader(
            prefix: prefix,
            packetNumber: packetNumber,
            pnLen: pnLen,
            payload: payload,
            protector: protector
        )
    }

    /// Encodes a protected QUIC v1 1-RTT Short Header packet (RFC 9000 §17.3).
    public static func encodeShortHeader(
        dcid: [UInt8],
        packetNumber: UInt64,
        keyPhase: Bool = false,
        frames: [QUICFrame],
        protector: QUICPacketProtection
    ) throws(QUICProtocolError) -> [UInt8] {
        try encodeShortHeader(
            dcid: dcid,
            packetNumber: packetNumber,
            keyPhase: keyPhase,
            encodedFrames: encodeFrames(frames, pnLen: packetNumberLength(packetNumber)),
            protector: protector
        )
    }

    /// Seals `payload` as the frames of a 1-RTT packet, whatever its bytes: tests use it to reach
    /// the frame decoders with payloads no `QUICFrame` encodes.
    package static func encodeShortHeader(
        dcid: [UInt8],
        packetNumber: UInt64,
        keyPhase: Bool = false,
        encodedFrames payload: [UInt8],
        protector: QUICPacketProtection
    ) throws(QUICProtocolError) -> [UInt8] {
        let pnLen = packetNumberLength(packetNumber)
        // Header protection samples 16 bytes after the packet number (RFC 9001 §5.4.2).
        let minimum = max(1, 20 - pnLen - 16)
        let payload = payload + repeatElement(0, count: max(0, minimum - payload.count))
        var first: UInt8 = 0x40 | UInt8(pnLen - 1)
        if keyPhase { first |= 0x04 }
        var header: [UInt8] = [first]
        header.append(contentsOf: dcid)
        return try sealAndProtect(
            header: &header,
            packetNumber: packetNumber,
            pnLen: pnLen,
            isLong: false,
            payload: payload,
            protector: protector
        )
    }

    /// Decodes a single 1-RTT short-header datagram without allocating a per-space dictionary.
    ///
    /// Returns `nil` when authentication fails or the packet is truncated (RFC 9001 §5.5).
    public static func decodeShortHeaderDatagram(
        _ datagram: [UInt8],
        localCIDLength: Int,
        applicationProtector: QUICPacketProtection,
        nextApplicationProtector: QUICPacketProtection? = nil,
        currentKeyPhase: Bool = false,
        largestReceived: UInt64
    ) throws(QUICProtocolError) -> (packetNumber: UInt64, keyPhase: Bool, frames: [QUICFrame])? {
        guard let first = datagram.first, (first & 0x80) == 0 else {
            return nil
        }
        let relPNOffset = 1 + localCIDLength
        guard relPNOffset + 20 <= datagram.count else {
            return nil
        }
        var packet = datagram
        guard
            let (pn, keyPhase, plaintext) = try? unprotectAndOpenShort(
                packet: &packet,
                pnOffset: relPNOffset,
                protector: applicationProtector,
                nextProtector: nextApplicationProtector,
                currentKeyPhase: currentKeyPhase,
                largest: largestReceived
            )
        else {
            return nil
        }
        let frames = try authenticatedFrames(plaintext, firstByte: packet[0], isLong: false)
        return (packetNumber: pn, keyPhase: keyPhase, frames: frames)
    }

    /// Decodes all coalesced packets inside one received UDP datagram (RFC 9000 §12.2).
    public static func decodeDatagram(  // swiftlint:disable:this cyclomatic_complexity
        _ datagram: [UInt8],
        localCIDLength: Int,
        initialProtector: QUICPacketProtection?,
        handshakeProtector: QUICPacketProtection?,
        applicationProtector: QUICPacketProtection?,
        nextApplicationProtector: QUICPacketProtection? = nil,
        currentKeyPhase: Bool = false,
        largestReceived: [QUICPacketSpace: UInt64]
    ) throws(QUICProtocolError) -> [QUICDecodedPacket] {
        var packets: [QUICDecodedPacket] = []
        var offset = 0
        while offset < datagram.count {
            let first = datagram[offset]
            guard (first & 0x80) != 0 else {
                guard let protector = applicationProtector else { break }
                var slice = Array(datagram[offset ..< datagram.count])
                let relPNOffset = 1 + localCIDLength
                guard relPNOffset + 20 <= slice.count else { break }
                // RFC 9001 §5.5: what fails authentication is discarded, never answered.
                guard
                    let (pn, keyPhase, plaintext) = try? unprotectAndOpenShort(
                        packet: &slice,
                        pnOffset: relPNOffset,
                        protector: protector,
                        nextProtector: nextApplicationProtector,
                        currentKeyPhase: currentKeyPhase,
                        largest: largestReceived[.application] ?? 0
                    )
                else { break }
                let frames = try authenticatedFrames(plaintext, firstByte: slice[0], isLong: false)
                packets.append(.shortHeader(packetNumber: pn, keyPhase: keyPhase, frames: frames))
                break
            }
            guard offset + 7 <= datagram.count else { break }
            let version =
                (UInt32(datagram[offset + 1]) << 24)
                | (UInt32(datagram[offset + 2]) << 16)
                | (UInt32(datagram[offset + 3]) << 8)
                | UInt32(datagram[offset + 4])
            guard version == version1 else { break }
            let packetType = (first & 0x30) >> 4
            let dcidLen = Int(datagram[offset + 5])
            let dcidStart = offset + 6
            guard dcidStart + dcidLen + 1 <= datagram.count else { break }
            let dcid = Array(datagram[dcidStart ..< (dcidStart + dcidLen)])
            let scidLen = Int(datagram[dcidStart + dcidLen])
            let scidStart = dcidStart + dcidLen + 1
            guard scidStart + scidLen <= datagram.count else { break }
            let scid = Array(datagram[scidStart ..< (scidStart + scidLen)])
            var cursor = scidStart + scidLen

            if packetType == 3 {
                guard datagram.count - cursor > 16 else { break }
                packets.append(
                    .retry(
                        dcid: dcid,
                        scid: scid,
                        token: Array(datagram[cursor ..< (datagram.count - 16)]),
                        rawPacket: Array(datagram[offset...])
                    )
                )
                break
            }

            var token: [UInt8] = []
            if packetType == 0 {
                let (tLen, consumed) = decodeVarintAt(datagram, offset: cursor)
                guard let tLen, cursor + consumed + Int(tLen) <= datagram.count else { break }
                cursor += consumed
                token = tLen == 0 ? [] : Array(datagram[cursor ..< (cursor + Int(tLen))])
                cursor += Int(tLen)
            }

            let (lengthVal, lenConsumed) = decodeVarintAt(datagram, offset: cursor)
            guard let lengthVal else { break }
            cursor += lenConsumed
            let pnOffset = cursor
            let packetEnd = pnOffset + Int(lengthVal)
            guard packetEnd <= datagram.count else { break }

            let space: QUICPacketSpace = packetType == 0 ? .initial : .handshake
            let protector: QUICPacketProtection? =
                packetType == 0 ? initialProtector : handshakeProtector
            if let protector {
                var slice = Array(datagram[offset ..< packetEnd])
                // RFC 9001 §5.5: discard what fails authentication and go on to the next packet.
                guard
                    let (pn, plaintext) = try? unprotectAndOpen(
                        packet: &slice,
                        pnOffset: pnOffset - offset,
                        isLong: true,
                        protector: protector,
                        largest: largestReceived[space] ?? 0
                    )
                else {
                    offset = packetEnd
                    continue
                }
                let frames = try authenticatedFrames(plaintext, firstByte: slice[0], isLong: true)
                if packetType == 0 {
                    packets.append(
                        .initial(
                            dcid: dcid, scid: scid, token: token, packetNumber: pn, frames: frames
                        )
                    )
                }
                else if packetType == 2 {
                    packets.append(
                        .handshake(dcid: dcid, scid: scid, packetNumber: pn, frames: frames)
                    )
                }
            }
            offset = packetEnd
        }
        return packets
    }

    // MARK: - Shared framing & protection helpers

    private static func buildLongPrefix(firstByte: UInt8, dcid: [UInt8], scid: [UInt8]) -> [UInt8] {
        var prefix: [UInt8] = [firstByte, 0x00, 0x00, 0x00, 0x01, UInt8(dcid.count)]
        prefix.append(contentsOf: dcid)
        prefix.append(UInt8(scid.count))
        prefix.append(contentsOf: scid)
        return prefix
    }

    private static func encodeFrames(_ frames: [QUICFrame], pnLen: Int) -> [UInt8] {
        var payload: [UInt8] = []
        for f in frames { f.encode(into: &payload) }
        let minPayload = max(1, 20 - pnLen - 16)
        if payload.count < minPayload {
            payload.append(contentsOf: repeatElement(0, count: minPayload - payload.count))
        }
        return payload
    }

    private static func sealLongHeader(
        prefix: [UInt8],
        packetNumber: UInt64,
        pnLen: Int,
        payload: [UInt8],
        protector: QUICPacketProtection
    ) throws(QUICProtocolError) -> [UInt8] {
        var header = prefix
        QUICVarint.encode(UInt64(pnLen + payload.count + 16), into: &header)
        return try sealAndProtect(
            header: &header,
            packetNumber: packetNumber,
            pnLen: pnLen,
            isLong: true,
            payload: payload,
            protector: protector
        )
    }

    private static func sealAndProtect(
        header: inout [UInt8],
        packetNumber: UInt64,
        pnLen: Int,
        isLong: Bool,
        payload: [UInt8],
        protector: QUICPacketProtection
    ) throws(QUICProtocolError) -> [UInt8] {
        let pnOffset = header.count
        for i in stride(from: pnLen - 1, through: 0, by: -1) {
            header.append(UInt8(truncatingIfNeeded: packetNumber >> (i * 8)))
        }
        var packet =
            header
            + (try protector.seal(plaintext: payload, header: header, packetNumber: packetNumber))
        let mask = try headerMask(in: packet, pnOffset: pnOffset, protector: protector)
        packet[0] ^= mask[0] & (isLong ? 0x0F : 0x1F)
        for i in 0 ..< pnLen { packet[pnOffset + i] ^= mask[1 + i] }
        return packet
    }

    private static func unprotectAndOpen(
        packet: inout [UInt8],
        pnOffset: Int,
        isLong: Bool,
        protector: QUICPacketProtection,
        largest: UInt64
    ) throws(QUICProtocolError) -> (UInt64, [UInt8]) {
        let mask = try headerMask(in: packet, pnOffset: pnOffset, protector: protector)
        packet[0] ^= mask[0] & (isLong ? 0x0F : 0x1F)
        let pnLen = Int(packet[0] & 0x03) + 1
        guard pnOffset + pnLen + 16 <= packet.count else {
            throw .malformedPacket("truncated packet number")
        }
        var truncated: UInt64 = 0
        for i in 0 ..< pnLen {
            packet[pnOffset + i] ^= mask[1 + i]
            truncated = (truncated << 8) | UInt64(packet[pnOffset + i])
        }
        let pn = QUICPacketProtection.decodePacketNumber(
            truncated: truncated,
            lengthBytes: pnLen,
            largestReceived: largest
        )
        let header = Array(packet[0 ..< (pnOffset + pnLen)])
        let ciphertext = Array(packet[(pnOffset + pnLen)...])
        return (pn, try protector.open(ciphertext: ciphertext, header: header, packetNumber: pn))
    }

    /// The frames of a packet that authenticated, after the checks that only then apply: reserved
    /// header bits are zero (RFC 9000 §17.2) and there is at least one frame (§12.4).
    private static func authenticatedFrames(
        _ plaintext: [UInt8],
        firstByte: UInt8,
        isLong: Bool
    ) throws(QUICProtocolError) -> [QUICFrame] {
        guard firstByte & (isLong ? 0x0C : 0x18) == 0 else {
            throw .transport(.protocolViolation, "reserved header bits set")
        }
        let frames = try QUICFrame.decodeAll(plaintext)
        guard !frames.isEmpty else {
            throw .transport(.protocolViolation, "packet without frames")
        }
        return frames
    }

    private static func unprotectAndOpenShort(
        packet: inout [UInt8],
        pnOffset: Int,
        protector: QUICPacketProtection,
        nextProtector: QUICPacketProtection?,
        currentKeyPhase: Bool,
        largest: UInt64
    ) throws(QUICProtocolError) -> (UInt64, Bool, [UInt8]) {
        let mask = try headerMask(in: packet, pnOffset: pnOffset, protector: protector)
        packet[0] ^= mask[0] & 0x1F
        let keyPhase = (packet[0] & 0x04) != 0
        let pnLen = Int(packet[0] & 0x03) + 1
        guard pnOffset + pnLen + 16 <= packet.count else {
            throw .malformedPacket("truncated packet number")
        }
        var truncated: UInt64 = 0
        for i in 0 ..< pnLen {
            packet[pnOffset + i] ^= mask[1 + i]
            truncated = (truncated << 8) | UInt64(packet[pnOffset + i])
        }
        let pn = QUICPacketProtection.decodePacketNumber(
            truncated: truncated,
            lengthBytes: pnLen,
            largestReceived: largest
        )
        let header = Array(packet[0 ..< (pnOffset + pnLen)])
        let ciphertext = Array(packet[(pnOffset + pnLen)...])
        let activeProtector =
            (keyPhase != currentKeyPhase) ? (nextProtector ?? protector) : protector
        let plaintext = try activeProtector.open(
            ciphertext: ciphertext, header: header, packetNumber: pn
        )
        return (pn, keyPhase, plaintext)
    }

    private static func headerMask(
        in packet: [UInt8],
        pnOffset: Int,
        protector: QUICPacketProtection
    ) throws(QUICProtocolError) -> [UInt8] {
        let sampleOffset = pnOffset + 4
        guard sampleOffset + 16 <= packet.count else {
            throw .malformedPacket("packet too short for header protection sample")
        }
        return try protector.headerProtectionMask(
            sample: Array(packet[sampleOffset ..< (sampleOffset + 16)])
        )
    }

    private static func packetNumberLength(_ pn: UInt64) -> Int {
        if pn < 0x80 {
            return 1
        }
        if pn < 0x8000 {
            return 2
        }
        if pn < 0x0080_0000 {
            return 3
        }
        return 4
    }

    private static func decodeVarintAt(_ bytes: [UInt8], offset: Int) -> (UInt64?, Int) {
        bytes.withUnsafeBytes { raw in
            var reader = unsafe ByteReader(raw, startingAt: offset)
            let before = reader.remaining
            let v = QUICVarint.decode(&reader)
            return (v, before - reader.remaining)
        }
    }
}
