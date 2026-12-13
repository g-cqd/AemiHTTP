//
//  QUICPacketProtection.swift
//  HTTPQUIC
//
//  RFC 9001 §5 — QUIC v1 packet protection (AEAD) and header protection (AES-ECB / ChaCha20).
//  Backed directly by the in-house constant-time `AemiAEAD` kernels (ARM64 FEAT_AES+PMULL / NEON,
//  x86-64 AES-NI+PCLMUL / AVX2, scalar oracle) with pre-expanded per-epoch key schedules and zero
//  BoringSSL / `_CryptoExtras` dependency. Verified bit-for-bit against RFC 9001 Appendix A.1/A.2.
//

internal import AemiAEAD
internal import AemiKernels
internal import Contracts
public import Crypto
public import HTTPTLS

internal import struct Foundation.Data

/// One direction's RFC 9001 §5 packet + header protection keys (`quic key`, `quic iv`, `quic hp`).
public struct QUICPacketProtection: Sendable, CustomStringConvertible, CustomDebugStringConvertible
{
    /// Redacted textual description (never exposes QUIC packet/header protection keys or IVs).
    public var description: String { "<QUICPacketProtection(\(suite)) redacted>" }

    /// Redacted debug description.
    public var debugDescription: String { description }

    /// Pre-expanded AEAD and header-protection key schedules for one QUIC key phase.
    private enum AEADSchedule: Sendable {
        case aesGCM(aead: AESGCM.Key, hp: AESGCM.Key)
        case chaChaPoly(aead: ChaCha20Poly1305.Key, hp: ChaCha20Poly1305.Key)

        static func make(suite: TLSCipherSuite, keyBytes: [UInt8], hpBytes: [UInt8]) -> Self? {
            switch suite {
                case .aes128GcmSha256, .aes256GcmSha384:
                    guard
                        let aead = try? AESGCM.Key(rawKey: keyBytes),
                        let hp = try? AESGCM.Key(rawKey: hpBytes)
                    else {
                        return nil
                    }
                    return .aesGCM(aead: aead, hp: hp)
                case .chaCha20Poly1305Sha256:
                    guard
                        let aead = try? ChaCha20Poly1305.Key(rawKey: keyBytes),
                        let hp = try? ChaCha20Poly1305.Key(rawKey: hpBytes)
                    else {
                        return nil
                    }
                    return .chaChaPoly(aead: aead, hp: hp)
            }
        }

        func withUpdatedAEADKey(keyBytes: [UInt8]) -> Self? {
            switch self {
                case .aesGCM(_, let hp):
                    return (try? AESGCM.Key(rawKey: keyBytes)).map { .aesGCM(aead: $0, hp: hp) }
                case .chaChaPoly(_, let hp):
                    return (try? ChaCha20Poly1305.Key(rawKey: keyBytes))
                        .map {
                            .chaChaPoly(aead: $0, hp: hp)
                        }
            }
        }
    }

    /// RFC 9000 §12.3 maximum valid QUIC packet number (`2^62 - 1`).
    @Proof(.realizes, .smt2("quic_nonce_and_pn_decode!max_pn"))
    public static let maxPacketNumber: UInt64 = QUICFormalLimits.maxPacketNumber

    /// Returns `true` iff `pn` is within the RFC 9000 §12.3 62-bit packet number ceiling.
    @Proof(.realizes, .smt2("isValidQUICPacketNumber"))
    @Spec(
        ensures: [
            "implies(result, pn <= 4611686018427387903)",
            "implies(pn > 4611686018427387903, !result)"
        ]
    )
    public static func isValidQUICPacketNumber(_ pn: UInt64) -> Bool {
        pn <= 4_611_686_018_427_387_903
    }

    /// Returns `true` iff `length` is a valid RFC 9000 §17.1 packet number byte width (`1...4`).
    @Proof(.realizes, .smt2("isValidQUICPNByteLength"))
    @Spec(
        ensures: [
            "implies(result, length >= 1 && length <= 4)",
            "implies(length < 1 || length > 4, !result)"
        ]
    )
    public static func isValidQUICPNByteLength(_ length: Int) -> Bool {
        length >= 1 && length <= 4
    }

    /// RFC 9001 §6.6 per-key-phase AEAD confidentiality limit (max encrypted packets before Key Update).
    ///
    @Proof(.realizes, .smt2("quic_aead_limits_and_key_update"))
    public static func confidentialityLimit(for suite: TLSCipherSuite) -> UInt64 {
        switch suite {
            case .aes128GcmSha256, .aes256GcmSha384:
                return QUICFormalLimits.aesGcmConfidentialityLimit
            case .chaCha20Poly1305Sha256:
                return QUICFormalLimits.chaChaConfidentialityLimit
        }
    }

    /// RFC 9001 §6.6 connection-lifetime AEAD integrity limit (max failed packet decryptions).
    ///
    @Proof(.realizes, .smt2("quic_aead_limits_and_key_update"))
    public static func integrityLimit(for suite: TLSCipherSuite) -> UInt64 {
        switch suite {
            case .aes128GcmSha256, .aes256GcmSha384:
                return QUICFormalLimits.aesGcmIntegrityLimit
            case .chaCha20Poly1305Sha256:
                return QUICFormalLimits.chaChaIntegrityLimit
        }
    }

    /// RFC 9001 §6.6 confidentiality limit for this protector's cipher suite.
    public var confidentialityLimit: UInt64 { Self.confidentialityLimit(for: suite) }

    /// RFC 9001 §6.6 integrity limit for this protector's cipher suite.
    public var integrityLimit: UInt64 { Self.integrityLimit(for: suite) }

    /// RFC 9001 §5.2 QUIC v1 Initial salt (`0x38762cf7f55934b34d179ae6a4c80cadccbb7f0a`).
    public static let v1InitialSalt: [UInt8] = [
        0x38, 0x76, 0x2C, 0xF7, 0xF5, 0x59, 0x34, 0xB3, 0x4D, 0x17,
        0x9A, 0xE6, 0xA4, 0xC8, 0x0C, 0xAD, 0xCC, 0xBB, 0x7F, 0x0A
    ]

    /// Negotiated TLS 1.3 cipher suite.
    public let suite: TLSCipherSuite
    private let keyBox: SecretBox
    private let ivSequencer: XORNonceSequencer?
    private let hpBox: SecretBox
    private let trafficSecret: SymmetricKey
    private let schedule: AEADSchedule?

    /// Raw AEAD packet protection key bytes (`quic key`), copied on demand from locked `SecretBox`.
    public var keyBytes: [UInt8] { Self.copyBox(keyBox) }
    /// Raw AEAD packet protection IV bytes (`quic iv`), derived at sequence 0 from `XORNonceSequencer`.
    public var ivBytes: [UInt8] { ivSequencer?.deriveNonce(for: 0) ?? [] }
    /// Raw header protection key bytes (`quic hp`), copied on demand from locked `SecretBox`.
    public var hpBytes: [UInt8] { Self.copyBox(hpBox) }

    private static func copyBox(_ box: SecretBox) -> [UInt8] {
        box.withSpan { span in
            var out = [UInt8](repeating: 0, count: span.count)
            for i in 0 ..< span.count { out[i] = span[i] }
            return out
        }
    }

    /// Derives `quic key`, `quic iv`, and `quic hp` from a TLS 1.3 traffic secret (RFC 9001 §5.1).
    public init(suite: TLSCipherSuite, trafficSecret: SymmetricKey) {
        self.suite = suite
        let keyLen = suite.keyLength
        let ivLen = suite.ivLength
        let k = suite.hash.expandLabel(
            trafficSecret, label: "quic key", context: [], length: keyLen
        )
        let iv = suite.hash.expandLabel(trafficSecret, label: "quic iv", context: [], length: ivLen)
        let hp = suite.hash.expandLabel(
            trafficSecret, label: "quic hp", context: [], length: keyLen
        )
        var kBytes = unsafe k.withUnsafeBytes { unsafe Array($0) }
        var iBytes = unsafe iv.withUnsafeBytes { unsafe Array($0) }
        var hBytes = unsafe hp.withUnsafeBytes { unsafe Array($0) }
        self.trafficSecret = trafficSecret
        self.schedule = AEADSchedule.make(suite: suite, keyBytes: kBytes, hpBytes: hBytes)
        self.keyBox = SecretBox(taking: &kBytes)
        self.ivSequencer = try? XORNonceSequencer(
            takingIV: &iBytes,
            sequenceLimit: Self.maxPacketNumber
        )
        self.hpBox = SecretBox(taking: &hBytes)
    }

    private init(
        suite: TLSCipherSuite,
        trafficSecret: SymmetricKey,
        keyBox: SecretBox,
        ivSequencer: XORNonceSequencer?,
        hpBox: SecretBox,
        schedule: AEADSchedule?
    ) {
        self.suite = suite
        self.trafficSecret = trafficSecret
        self.keyBox = keyBox
        self.ivSequencer = ivSequencer
        self.hpBox = hpBox
        self.schedule = schedule
    }

    /// RFC 9001 §6.1 Key Update: derives `secret_{n+1} = HKDF-Expand-Label(secret_n, "quic ku", "", Hash.length)`
    /// and fresh AEAD key + IV while preserving the header-protection key unchanged.
    public func updatedKeyPhase() -> Self {
        let nextSecret = suite.hash.expandLabel(
            trafficSecret,
            label: "quic ku",
            context: [],
            length: suite.hash.digestByteCount
        )
        let nextKey = suite.hash.expandLabel(
            nextSecret, label: "quic key", context: [], length: suite.keyLength
        )
        let nextIV = suite.hash.expandLabel(
            nextSecret, label: "quic iv", context: [], length: suite.ivLength
        )
        var nextKeyBytes = unsafe nextKey.withUnsafeBytes { unsafe Array($0) }
        var nextIVBytes = unsafe nextIV.withUnsafeBytes { unsafe Array($0) }
        let nextSchedule =
            schedule?.withUpdatedAEADKey(keyBytes: nextKeyBytes)
            ?? AEADSchedule.make(suite: suite, keyBytes: nextKeyBytes, hpBytes: hpBytes)
        return Self(
            suite: suite,
            trafficSecret: nextSecret,
            keyBox: SecretBox(taking: &nextKeyBytes),
            ivSequencer: try? XORNonceSequencer(
                takingIV: &nextIVBytes,
                sequenceLimit: Self.maxPacketNumber
            ),
            hpBox: hpBox,
            schedule: nextSchedule
        )
    }

    /// RFC 9001 §5.8 fixed Retry Integrity Tag key (`be0c690b9f66575a1d766b54e368c84e`) & nonce
    /// (`461599d35d632bf2239825bb`).
    private static let retryKey: AESGCM.Key? = try? AESGCM.Key(rawKey: [
        0xBE, 0x0C, 0x69, 0x0B, 0x9F, 0x66, 0x57, 0x5A,
        0x1D, 0x76, 0x6B, 0x54, 0xE3, 0x68, 0xC8, 0x4E
    ])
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
        guard let retryKey else { throw .decryptionFailed }
        var pseudo: [UInt8] = [UInt8(originalDestinationConnectionID.count)]
        pseudo.append(contentsOf: originalDestinationConnectionID)
        pseudo.append(contentsOf: retryPacketWithoutTag)
        do {
            let box = try retryKey.seal(nonce: retryNonceBytes, plaintext: [], aad: pseudo)
            return box.tag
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
        guard fullRetryPacket.count > 16 else {
            return false
        }
        let body = Array(fullRetryPacket.dropLast(16))
        let tag = Array(fullRetryPacket.suffix(16))
        guard
            let expected = try? retryIntegrityTag(
                originalDestinationConnectionID: originalDestinationConnectionID,
                retryPacketWithoutTag: body
            )
        else { return false }
        return AemiKernels.constantTimeEqual(expected, tag)
    }

    /// Derives the RFC 9001 §5.2 Initial client and server packet protectors for `destinationConnectionID`.
    public static func initialProtectors(
        destinationConnectionID: [UInt8]
    ) -> (client: Self, server: Self) {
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
            client: Self(suite: .aes128GcmSha256, trafficSecret: clientSecret),
            server: Self(suite: .aes128GcmSha256, trafficSecret: serverSecret)
        )
    }

    /// Computes the 12-byte packet nonce `iv XOR packetNumber` (RFC 9001 §5.3).
    private func nonce(for packetNumber: UInt64) -> [UInt8] {
        ivSequencer?.deriveNonce(for: packetNumber) ?? [UInt8](repeating: 0, count: 12)
    }

    /// AEAD-encrypts `plaintext` with `header` as AAD, returning `ciphertext || 16-byte tag` (RFC 9001 §5.3).
    public func seal(
        plaintext: [UInt8],
        header: [UInt8],
        packetNumber: UInt64
    ) throws(QUICProtocolError) -> [UInt8] {
        guard Self.isValidQUICPacketNumber(packetNumber) else {
            throw .transport(.aeadLimitReached, "packet number exceeds 2^62 - 1 (RFC 9000 §12.3)")
        }
        guard let schedule else { throw .decryptionFailed }
        let n = nonce(for: packetNumber)
        var ciphertext = [UInt8](repeating: 0, count: plaintext.count)
        var tag = [UInt8](repeating: 0, count: 16)
        do {
            switch schedule {
                case .aesGCM(let aead, _):
                    try aead.sealInto(
                        nonce: n,
                        plaintext: plaintext,
                        aad: header,
                        ciphertext: &ciphertext,
                        tag: &tag
                    )
                case .chaChaPoly(let aead, _):
                    try aead.sealInto(
                        nonce: n,
                        plaintext: plaintext,
                        aad: header,
                        ciphertext: &ciphertext,
                        tag: &tag
                    )
            }
        }
        catch {
            throw .decryptionFailed
        }
        ciphertext.append(contentsOf: tag)
        return ciphertext
    }

    /// AEAD-decrypts `ciphertext` (ending with 16-byte tag) with `header` as AAD (RFC 9001 §5.3).
    public func open(
        ciphertext: [UInt8],
        header: [UInt8],
        packetNumber: UInt64
    ) throws(QUICProtocolError) -> [UInt8] {
        guard Self.isValidQUICPacketNumber(packetNumber) else {
            throw .transport(.aeadLimitReached, "packet number exceeds 2^62 - 1 (RFC 9000 §12.3)")
        }
        guard ciphertext.count >= 16, let schedule else { throw .decryptionFailed }
        let ctLen = ciphertext.count - 16
        let ct = Array(ciphertext[0 ..< ctLen])
        let tag = Array(ciphertext[ctLen ..< ciphertext.count])
        let n = nonce(for: packetNumber)
        var plaintext = [UInt8](repeating: 0, count: ctLen)
        do {
            switch schedule {
                case .aesGCM(let aead, _):
                    try aead.openInto(
                        nonce: n,
                        ciphertext: ct,
                        tag: tag,
                        aad: header,
                        plaintext: &plaintext
                    )
                case .chaChaPoly(let aead, _):
                    try aead.openInto(
                        nonce: n,
                        ciphertext: ct,
                        tag: tag,
                        aad: header,
                        plaintext: &plaintext
                    )
            }
        }
        catch {
            throw .decryptionFailed
        }
        return plaintext
    }

    /// Computes the 5-byte RFC 9001 §5.4.3/§5.4.4 header-protection mask from a 16-byte `sample`.
    public func headerProtectionMask(sample: [UInt8]) throws(QUICProtocolError) -> [UInt8] {
        guard sample.count == 16 else {
            throw .malformedPacket("header protection sample must be 16 bytes")
        }
        guard let schedule else { throw .decryptionFailed }
        do {
            switch schedule {
                case .aesGCM(_, let hp):
                    let block = try hp.ecbBlock(sample)
                    return Array(block[0 ..< 5])
                case .chaChaPoly(_, let hp):
                    return try hp.headerProtectionMask(sample)
            }
        }
        catch {
            throw .decryptionFailed
        }
    }

    /// Reconstructs the full packet number from a truncated `truncatedPN` of `pnLength` bytes (RFC 9000 Appendix
    /// A.3).
    @Proof(.realizes, .smt2("quic_nonce_and_pn_decode!decoded"))
    public static func decodePacketNumber(
        truncated: UInt64,
        lengthBytes: Int,
        largestReceived: UInt64
    ) -> UInt64 {
        let clampedLength = Self.isValidQUICPNByteLength(lengthBytes) ? lengthBytes : 4
        let expected = largestReceived &+ 1
        let nbits = UInt64(clampedLength * 8)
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
