//
//  QUICPacketProtection.swift
//  HTTPQUIC
//
//  RFC 9001 §5 — QUIC v1 packet protection (AEAD) and header protection (AES-ECB / ChaCha20).
//  Verified bit-for-bit against RFC 9001 Appendix A.1/A.2 test vectors.
//

public import Crypto
public import HTTPTLS
internal import _CryptoExtras

internal import struct Foundation.Data

/// Errors raised by QUIC packet protection or framing.
public enum QUICProtocolError: Error, Sendable, Equatable {
    case decryptionFailed
    case malformedPacket(String)
    case malformedFrame(String)
    case handshakeFailed(String)
    case connectionClosed(errorCode: UInt64, reason: String)
    case timedOut
    case ioFailed(String)
}

/// One direction's RFC 9001 §5 packet + header protection keys (`quic key`, `quic iv`, `quic hp`).
public struct QUICPacketProtection: Sendable {
    /// RFC 9001 §5.2 QUIC v1 Initial salt (`0x38762cf7f55934b34d179ae6a4c80cadccbb7f0a`).
    public static let v1InitialSalt: [UInt8] = [
        0x38, 0x76, 0x2C, 0xF7, 0xF5, 0x59, 0x34, 0xB3, 0x4D, 0x17,
        0x9A, 0xE6, 0xA4, 0xC8, 0x0C, 0xAD, 0xCC, 0xBB, 0x7F, 0x0A
    ]

    /// Negotiated TLS 1.3 cipher suite.
    public let suite: TLSCipherSuite
    /// Raw AEAD packet protection key bytes (`quic key`).
    public let keyBytes: [UInt8]
    /// Raw AEAD packet protection IV bytes (`quic iv`).
    public let ivBytes: [UInt8]
    /// Raw header protection key bytes (`quic hp`).
    public let hpBytes: [UInt8]
    private let trafficSecret: SymmetricKey
    private let aeadKey: SymmetricKey
    private let hpKey: SymmetricKey

    /// Derives `quic key`, `quic iv`, and `quic hp` from a TLS 1.3 traffic secret (RFC 9001 §5.1).
    public init(suite: TLSCipherSuite, trafficSecret: SymmetricKey) {
        self.suite = suite
        let keyLen = suite.keyLength
        let ivLen = suite.ivLength
        let k = suite.hash.expandLabel(
            trafficSecret, label: "quic key", context: [], length: keyLen)
        let iv = suite.hash.expandLabel(trafficSecret, label: "quic iv", context: [], length: ivLen)
        let hp = suite.hash.expandLabel(
            trafficSecret, label: "quic hp", context: [], length: keyLen)
        self.trafficSecret = trafficSecret
        self.aeadKey = k
        self.hpKey = hp
        self.keyBytes = unsafe k.withUnsafeBytes { Array($0) }
        self.ivBytes = unsafe iv.withUnsafeBytes { Array($0) }
        self.hpBytes = unsafe hp.withUnsafeBytes { Array($0) }
    }

    private init(
        suite: TLSCipherSuite,
        trafficSecret: SymmetricKey,
        aeadKey: SymmetricKey,
        ivBytes: [UInt8],
        hpKey: SymmetricKey,
        hpBytes: [UInt8]
    ) {
        self.suite = suite
        self.trafficSecret = trafficSecret
        self.aeadKey = aeadKey
        self.hpKey = hpKey
        self.keyBytes = unsafe aeadKey.withUnsafeBytes { Array($0) }
        self.ivBytes = ivBytes
        self.hpBytes = hpBytes
    }

    /// RFC 9001 §6.1 Key Update: derives `secret_{n+1} = HKDF-Expand-Label(secret_n, "quic ku", "", Hash.length)`
    /// and fresh AEAD key + IV while preserving the header-protection key unchanged.
    public func updatedKeyPhase() -> QUICPacketProtection {
        let nextSecret = suite.hash.expandLabel(
            trafficSecret,
            label: "quic ku",
            context: [],
            length: suite.hash.digestByteCount
        )
        let nextKey = suite.hash.expandLabel(
            nextSecret, label: "quic key", context: [], length: suite.keyLength)
        let nextIV = suite.hash.expandLabel(
            nextSecret, label: "quic iv", context: [], length: suite.ivLength)
        let nextIVBytes = unsafe nextIV.withUnsafeBytes { Array($0) }
        return QUICPacketProtection(
            suite: suite,
            trafficSecret: nextSecret,
            aeadKey: nextKey,
            ivBytes: nextIVBytes,
            hpKey: hpKey,
            hpBytes: hpBytes
        )
    }

    /// RFC 9001 §5.8 fixed Retry Integrity Tag key (`be0c690b9f66575a1d766b54e368c84e`) & nonce (`461599d35d632bf2239825bb`).
    private static let retryKeyBytes: [UInt8] = [
        0xBE, 0x0C, 0x69, 0x0B, 0x9F, 0x66, 0x57, 0x5A,
        0x1D, 0x76, 0x6B, 0x54, 0xE3, 0x68, 0xC8, 0x4E
    ]
    private static let retryNonceBytes: [UInt8] = [
        0x46, 0x15, 0x99, 0xD3, 0x5D, 0x63, 0x2B, 0xF2,
        0x23, 0x98, 0x25, 0xBB
    ]

    /// Computes the 16-byte RFC 9001 §5.8 Retry Integrity Tag (AES-128-GCM with empty plaintext and
    /// Retry Pseudo-Packet = `ODCID Length (1) || ODCID || retryPacketWithoutTag` as AAD).
    public static func retryIntegrityTag(
        originalDestinationConnectionID: [UInt8],
        retryPacketWithoutTag: [UInt8]
    ) throws(QUICProtocolError) -> [UInt8] {
        var pseudo: [UInt8] = [UInt8(originalDestinationConnectionID.count)]
        pseudo.append(contentsOf: originalDestinationConnectionID)
        pseudo.append(contentsOf: retryPacketWithoutTag)
        do {
            let box = try AES.GCM.seal(
                [UInt8](),
                using: SymmetricKey(data: retryKeyBytes),
                nonce: AES.GCM.Nonce(data: retryNonceBytes),
                authenticating: pseudo
            )
            return Array(box.tag)
        }
        catch {
            throw .decryptionFailed
        }
    }

    /// Constant-time verification of a received QUIC v1 Retry packet's 16-byte integrity tag (RFC 9001 §5.8).
    public static func verifyRetryPacket(
        _ fullRetryPacket: [UInt8],
        originalDestinationConnectionID: [UInt8]
    ) -> Bool {
        guard fullRetryPacket.count > 16 else { return false }
        let body = Array(fullRetryPacket.dropLast(16))
        let tag = Array(fullRetryPacket.suffix(16))
        guard
            let expected = try? retryIntegrityTag(
                originalDestinationConnectionID: originalDestinationConnectionID,
                retryPacketWithoutTag: body
            )
        else { return false }
        var diff: UInt8 = 0
        for i in 0 ..< 16 { diff |= expected[i] ^ tag[i] }
        return diff == 0
    }

    /// Derives the RFC 9001 §5.2 Initial client and server packet protectors for `destinationConnectionID`.
    public static func initialProtectors(
        destinationConnectionID: [UInt8]
    ) -> (client: QUICPacketProtection, server: QUICPacketProtection) {
        let initialSecret = SymmetricKey(
            data: HKDF<SHA256>
                .extract(
                    inputKeyMaterial: SymmetricKey(data: destinationConnectionID),
                    salt: Data(v1InitialSalt)
                )
        )
        let clientSecret = TLSHashFunction.sha256.expandLabel(
            initialSecret,
            label: "client in",
            context: [],
            length: 32
        )
        let serverSecret = TLSHashFunction.sha256.expandLabel(
            initialSecret,
            label: "server in",
            context: [],
            length: 32
        )
        return (
            client: QUICPacketProtection(suite: .aes128GcmSha256, trafficSecret: clientSecret),
            server: QUICPacketProtection(suite: .aes128GcmSha256, trafficSecret: serverSecret)
        )
    }

    /// Computes the 12-byte packet nonce `iv XOR packetNumber` (RFC 9001 §5.3).
    private func nonce(for packetNumber: UInt64) -> [UInt8] {
        var n = ivBytes
        let count = n.count
        for i in 0 ..< 8 {
            n[count - 1 - i] ^= UInt8(truncatingIfNeeded: packetNumber >> (i * 8))
        }
        return n
    }

    /// AEAD-encrypts `plaintext` with `header` as AAD, returning `ciphertext || 16-byte tag` (RFC 9001 §5.3).
    public func seal(
        plaintext: [UInt8],
        header: [UInt8],
        packetNumber: UInt64
    ) throws(QUICProtocolError) -> [UInt8] {
        let n = nonce(for: packetNumber)
        do {
            switch suite {
                case .aes128GcmSha256, .aes256GcmSha384:
                    let box = try AES.GCM.seal(
                        plaintext, using: aeadKey, nonce: AES.GCM.Nonce(data: n),
                        authenticating: header)
                    return Array(box.ciphertext) + Array(box.tag)
                case .chaCha20Poly1305Sha256:
                    let box = try ChaChaPoly.seal(
                        plaintext, using: aeadKey, nonce: ChaChaPoly.Nonce(data: n),
                        authenticating: header)
                    return Array(box.ciphertext) + Array(box.tag)
            }
        }
        catch {
            throw .decryptionFailed
        }
    }

    /// AEAD-decrypts `ciphertext` (ending with 16-byte tag) with `header` as AAD (RFC 9001 §5.3).
    public func open(
        ciphertext: [UInt8],
        header: [UInt8],
        packetNumber: UInt64
    ) throws(QUICProtocolError) -> [UInt8] {
        guard ciphertext.count >= 16 else { throw .decryptionFailed }
        let ct = ciphertext.prefix(ciphertext.count - 16)
        let tag = ciphertext.suffix(16)
        let n = nonce(for: packetNumber)
        do {
            switch suite {
                case .aes128GcmSha256, .aes256GcmSha384:
                    let box = try AES.GCM.SealedBox(
                        nonce: AES.GCM.Nonce(data: n),
                        ciphertext: ct,
                        tag: tag
                    )
                    return Array(try AES.GCM.open(box, using: aeadKey, authenticating: header))
                case .chaCha20Poly1305Sha256:
                    let box = try ChaChaPoly.SealedBox(
                        nonce: ChaChaPoly.Nonce(data: n),
                        ciphertext: ct,
                        tag: tag
                    )
                    return Array(try ChaChaPoly.open(box, using: aeadKey, authenticating: header))
            }
        }
        catch {
            throw .decryptionFailed
        }
    }

    /// Computes the 5-byte RFC 9001 §5.4.3/§5.4.4 header-protection mask from a 16-byte `sample`.
    ///
    /// Uses AES-CTR with `IV = sample` on 16 zero bytes (mathematically identical to single-block
    /// AES-ECB(hp_key, sample)) or pure RFC 8439 ChaCha20 block function for ChaCha20-Poly1305.
    public func headerProtectionMask(sample: [UInt8]) throws(QUICProtocolError) -> [UInt8] {
        guard sample.count == 16 else {
            throw .malformedPacket("header protection sample must be 16 bytes")
        }
        switch suite {
            case .aes128GcmSha256, .aes256GcmSha384:
                do {
                    let nonce = try AES._CTR.Nonce(nonceBytes: sample)
                    let block = try AES._CTR.encrypt(
                        [UInt8](repeating: 0, count: 16), using: hpKey, nonce: nonce)
                    return Array(block.prefix(5))
                }
                catch {
                    throw .decryptionFailed
                }
            case .chaCha20Poly1305Sha256:
                return Self.chacha20HeaderMask(key: hpBytes, sample: sample)
        }
    }

    /// RFC 9001 §5.4.4: `counter = sample[0..<4]` (little-endian), `nonce = sample[4..<16]`,
    /// 5 bytes of RFC 8439 ChaCha20 keystream.
    private static func chacha20HeaderMask(key: [UInt8], sample: [UInt8]) -> [UInt8] {
        func loadLE(_ b: [UInt8], _ o: Int) -> UInt32 {
            UInt32(b[o]) | (UInt32(b[o + 1]) << 8) | (UInt32(b[o + 2]) << 16)
                | (UInt32(b[o + 3]) << 24)
        }
        var state: [UInt32] = [
            0x6170_7865, 0x3320_646E, 0x7962_2D32, 0x6B20_6574,
            loadLE(key, 0), loadLE(key, 4), loadLE(key, 8), loadLE(key, 12),
            loadLE(key, 16), loadLE(key, 20), loadLE(key, 24), loadLE(key, 28),
            loadLE(sample, 0), loadLE(sample, 4), loadLE(sample, 8), loadLE(sample, 12)
        ]
        var working = state
        @inline(__always)
        func rotl(_ v: UInt32, _ n: UInt32) -> UInt32 { (v << n) | (v >> (32 - n)) }
        @inline(__always)
        func qr(_ a: Int, _ b: Int, _ c: Int, _ d: Int) {
            working[a] &+= working[b]
            working[d] ^= working[a]
            working[d] = rotl(working[d], 16)
            working[c] &+= working[d]
            working[b] ^= working[c]
            working[b] = rotl(working[b], 12)
            working[a] &+= working[b]
            working[d] ^= working[a]
            working[d] = rotl(working[d], 8)
            working[c] &+= working[d]
            working[b] ^= working[c]
            working[b] = rotl(working[b], 7)
        }
        for _ in 0 ..< 10 {
            qr(0, 4, 8, 12)
            qr(1, 5, 9, 13)
            qr(2, 6, 10, 14)
            qr(3, 7, 11, 15)
            qr(0, 5, 10, 15)
            qr(1, 6, 11, 12)
            qr(2, 7, 8, 13)
            qr(3, 4, 9, 14)
        }
        for i in 0 ..< 16 { state[i] &+= working[i] }
        var out: [UInt8] = []
        out.reserveCapacity(8)
        for word in state.prefix(2) {
            out.append(UInt8(truncatingIfNeeded: word))
            out.append(UInt8(truncatingIfNeeded: word >> 8))
            out.append(UInt8(truncatingIfNeeded: word >> 16))
            out.append(UInt8(truncatingIfNeeded: word >> 24))
        }
        return Array(out.prefix(5))
    }

    /// Reconstructs the full packet number from a truncated `truncatedPN` of `pnLength` bytes (RFC 9000 Appendix A.3).
    public static func decodePacketNumber(
        truncated: UInt64,
        lengthBytes: Int,
        largestReceived: UInt64
    ) -> UInt64 {
        let expected = largestReceived &+ 1
        let nbits = UInt64(lengthBytes * 8)
        let win: UInt64 = 1 << nbits
        let half = win >> 1
        let mask = win &- 1
        let candidate = (expected & ~mask) | truncated
        if candidate + half <= expected, candidate < (1 << 62) - win {
            return candidate + win
        }
        if candidate > expected + half, candidate >= win {
            return candidate - win
        }
        return candidate
    }
}
