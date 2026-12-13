//
//  TLSRecordProtector.swift
//  HTTPTLS
//
//  RFC 8446 §5.2/§5.3 — one direction's record protection. Sealing builds the
//  `TLSInnerPlaintext` (content ∥ type ∥ zero padding, §5.4) in fixed scratch, forms the nonce
//  as `write_iv XOR padded sequence` (§5.3), and AEAD-protects with the 5-octet record header
//  as additional data; opening reverses it. AEAD runs directly on the in-house constant-time
//  `AemiAEAD` kernels (ARM64 FEAT_AES+PMULL / NEON, x86-64 AES-NI+PCLMUL / AVX2, scalar oracle)
//  with pre-expanded per-epoch key schedules and zero per-record `Data` allocations.
//
//  Two invariants are absolute:
//    • UNIFORM deprotection failure — every open error is ``TLSRecordError/badRecordMac``
//      (§5.2), one catch, one case, no leaked distinction between tag/padding/shape failures.
//    • The sequence NEVER wraps — sealing and opening refuse at the §5.5 bound with
//      ``TLSRecordError/recordLimitReached``; ``needsKeyUpdate`` trips first so Phase 3b can
//      drive the §4.6.3 KeyUpdate via ``ratchet()`` (§7.2) with margin to spare.
//

internal import AemiAEAD
internal import AemiKernels
internal import Contracts
public import Crypto

/// One direction's §5.2 record protection: seal/open, §5.3 nonces, §5.5 limits, §7.2 ratchet.
public struct TLSRecordProtector: Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    /// Redacted textual description (never exposes traffic secrets or IVs).
    public var description: String {
        "<TLSRecordProtector(\(suite)) gen=\(generation) seq=\(sequenceNumber)>"
    }

    /// Redacted debug description.
    public var debugDescription: String { description }

    /// Pre-expanded AEAD key schedule for one TLS 1.3 traffic epoch.
    private enum AEADKey: Sendable {
        case aesGCM(AESGCM.Key)
        case chaChaPoly(ChaCha20Poly1305.Key)

        static func make(suite: TLSCipherSuite, keyBytes: [UInt8]) -> Self? {
            switch suite {
                case .aes128GcmSha256, .aes256GcmSha384:
                    return (try? AESGCM.Key(rawKey: keyBytes)).map(Self.aesGCM)
                case .chaCha20Poly1305Sha256:
                    return (try? ChaCha20Poly1305.Key(rawKey: keyBytes)).map(Self.chaChaPoly)
            }
        }
    }

    /// How many records before ``needsKeyUpdate`` trips — a 2^16-record margin under the §5.5
    /// hard bound so a KeyUpdate flight has room to complete.
    @Proof(.realizes, .smt2("tls13_record_nonce_limits!margin"))
    static let keyUpdateMargin: UInt64 = TLSRecordFormalLimits.keyUpdateMargin

    @Proof(.realizes, .smt2("tlsKeyUpdateThreshold"))
    @Spec(
        ensures: [
            "result <= limit",
            "implies(margin <= limit, result + margin == limit)",
            "implies(margin > limit, result == 0)"
        ]
    )
    static func tlsKeyUpdateThreshold(limit: UInt64, margin: UInt64) -> UInt64 {
        limit >= margin ? limit - margin : 0
    }

    @Proof(.realizes, .smt2("isWithinTLSRecordLimit"))
    @Spec(
        requires: ["sequence >= 0", "limit >= 0"],
        ensures: ["implies(result, sequence < limit)", "implies(sequence >= limit, !result)"]
    )
    static func isWithinTLSRecordLimit(sequence: Int, limit: Int) -> Bool {
        sequence < limit
    }

    /// The suite whose AEAD and geometry protect this direction.
    public let suite: TLSCipherSuite
    /// The live traffic secret (retained solely to feed the §7.2 ratchet).
    private var trafficSecret: SymmetricKey
    /// The §7.3 key/IV pair derived from ``trafficSecret``.
    private var keys: TLSTrafficKeys
    /// Shared RFC 8446 §5.3 XOR nonce deriver holding an auto-zeroizing IV.
    private var nonceSequencer: XORNonceSequencer?
    /// Pre-expanded `AemiAEAD` key schedule for the current traffic epoch.
    private var aeadKey: AEADKey?
    /// The reused 12-octet §5.3 nonce buffer (`write_iv XOR sequence`, rebuilt per record).
    private var nonceScratch: [UInt8]
    /// The reused §5.4 `TLSInnerPlaintext` assembly buffer (capacity fixed at init).
    private var innerScratch: [UInt8]
    /// Reused ciphertext/plaintext scratch buffer for zero-copy AEAD seal/open.
    private var cipherScratch: [UInt8]
    /// Reused 16-octet AEAD tag scratch buffer.
    private var tagScratch: [UInt8]
    /// The reused 5-octet header buffer (the AEAD's additional data, §5.2).
    private var headerScratch: [UInt8]
    /// The next record's sequence number (§5.3; starts at 0 on every key change).
    ///
    /// Internally settable so the §5.5 limit behavior is testable without 2^24 seals.
    public internal(set) var sequenceNumber: UInt64 = 0
    /// How many §7.2 ratchets this direction has taken (generation 0 = the installed secret).
    public private(set) var generation = 0

    /// Derives a direction's protection state from its §7.1 traffic secret.
    public init(suite: TLSCipherSuite, trafficSecret: SymmetricKey) {
        self.suite = suite
        self.trafficSecret = trafficSecret
        let derived = TLSTrafficKeys(suite: suite, trafficSecret: trafficSecret)
        keys = derived
        var ivCopy = derived.ivBytes
        nonceSequencer = try? XORNonceSequencer(
            takingIV: &ivCopy,
            sequenceLimit: suite.protectionSoftLimit,
            rotationMargin: Self.keyUpdateMargin
        )
        var rawKeyBytes = unsafe derived.key.withUnsafeBytes { unsafe Array($0) }
        defer { AemiKernels.secureZero(&rawKeyBytes) }
        aeadKey = AEADKey.make(suite: suite, keyBytes: rawKeyBytes)
        nonceScratch = [UInt8](repeating: 0, count: suite.ivLength)
        innerScratch = []
        innerScratch.reserveCapacity(TLSRecordLimits.maxInnerPlaintextLength)
        cipherScratch = []
        cipherScratch.reserveCapacity(TLSRecordLimits.maxInnerPlaintextLength)
        tagScratch = [UInt8](repeating: 0, count: suite.tagLength)
        headerScratch = [UInt8](repeating: 0, count: TLSRecordLimits.headerLength)
    }

    /// Whether this direction is close enough to the §5.5 limit that the peer must be asked to
    /// rekey (Phase 3b sends KeyUpdate and calls ``ratchet()``).
    @Proof(.establishes, .smt2("tls13_record_nonce_limits!margin_ok"))
    public var needsKeyUpdate: Bool {
        let limit = suite.protectionSoftLimit
        return sequenceNumber
            >= Self.tlsKeyUpdateThreshold(limit: limit, margin: Self.keyUpdateMargin)
    }

    /// §7.2's KeyUpdate ratchet: `traffic_secret_N+1 = HKDF-Expand-Label(traffic_secret_N,
    /// "traffic upd", …)`; fresh keys, sequence back to 0, old secret dropped.
    public mutating func ratchet() {
        trafficSecret = TLSKeySchedule.nextTrafficSecret(after: trafficSecret, hash: suite.hash)
        keys = TLSTrafficKeys(suite: suite, trafficSecret: trafficSecret)
        var ivCopy = keys.ivBytes
        nonceSequencer = try? XORNonceSequencer(
            takingIV: &ivCopy,
            sequenceLimit: suite.protectionSoftLimit,
            rotationMargin: Self.keyUpdateMargin
        )
        var rawKeyBytes = unsafe keys.key.withUnsafeBytes { unsafe Array($0) }
        defer { AemiKernels.secureZero(&rawKeyBytes) }
        aeadKey = AEADKey.make(suite: suite, keyBytes: rawKeyBytes)
        sequenceNumber = 0
        generation += 1
    }

    // MARK: Seal (§5.2 protect)

    /// Seals one record: appends header ∥ AEAD(content ∥ type ∥ padding) to `out` (§5.2–§5.4).
    public mutating func seal(
        type: TLSContentType,
        fragment: ArraySlice<UInt8>,
        paddedLength: Int = 0,
        into out: inout [UInt8]
    ) throws(TLSRecordError) {
        guard fragment.count <= TLSRecordLimits.maxPlaintextLength else {
            throw .oversizeFragment
        }
        let seqInt = Int(clamping: sequenceNumber)
        let limInt = Int(clamping: suite.protectionSoftLimit)
        guard Self.isWithinTLSRecordLimit(sequence: seqInt, limit: limInt) else {
            throw .recordLimitReached
        }
        guard let aeadKey else {
            throw .sealFailed
        }
        defer { AemiKernels.secureZero(&innerScratch) }
        innerScratch.removeAll(keepingCapacity: true)
        innerScratch.append(contentsOf: fragment)
        innerScratch.append(type.rawValue)
        let target = min(
            max(paddedLength, innerScratch.count), TLSRecordLimits.maxInnerPlaintextLength
        )
        while innerScratch.count < target {
            innerScratch.append(0)
        }
        let bodyLength = innerScratch.count + suite.tagLength
        headerScratch[0] = TLSContentType.applicationData.rawValue
        headerScratch[1] = TLSRecordLimits.legacyVersionMajor
        headerScratch[2] = TLSRecordLimits.legacyVersionMinor
        headerScratch[3] = UInt8(truncatingIfNeeded: bodyLength >> 8)
        headerScratch[4] = UInt8(truncatingIfNeeded: bodyLength)
        buildNonce()

        cipherScratch.removeAll(keepingCapacity: true)
        cipherScratch.append(contentsOf: repeatElement(0 as UInt8, count: innerScratch.count))
        do {
            switch aeadKey {
                case .aesGCM(let key):
                    try key.sealInto(
                        nonce: nonceScratch,
                        plaintext: innerScratch,
                        aad: headerScratch,
                        ciphertext: &cipherScratch,
                        tag: &tagScratch
                    )
                case .chaChaPoly(let key):
                    try key.sealInto(
                        nonce: nonceScratch,
                        plaintext: innerScratch,
                        aad: headerScratch,
                        ciphertext: &cipherScratch,
                        tag: &tagScratch
                    )
            }
        }
        catch {
            throw .sealFailed
        }
        out.append(contentsOf: headerScratch)
        out.append(contentsOf: cipherScratch)
        out.append(contentsOf: tagScratch)
        sequenceNumber += 1
    }

    // MARK: Open (§5.2 deprotect)

    /// Opens one protected record body (everything after the 5-octet header) and returns the
    /// inner content type and content — or the SINGLE uniform ``TLSRecordError/badRecordMac``.
    public mutating func open(
        header: ArraySlice<UInt8>, body: ArraySlice<UInt8>
    ) throws(TLSRecordError) -> (type: TLSContentType, content: [UInt8]) {
        guard body.count <= TLSRecordLimits.maxCiphertextLength else {
            throw .recordOverflow
        }
        let seqInt = Int(clamping: sequenceNumber)
        let limInt = Int(clamping: suite.protectionSoftLimit)
        guard Self.isWithinTLSRecordLimit(sequence: seqInt, limit: limInt) else {
            throw .recordLimitReached
        }
        guard body.count >= suite.tagLength + 1, let aeadKey else {
            throw .badRecordMac
        }
        buildNonce()

        let ctLen = body.count - suite.tagLength
        let ctSlice = Array(body[body.startIndex ..< body.index(body.startIndex, offsetBy: ctLen)])
        let tagSlice = Array(body[body.index(body.startIndex, offsetBy: ctLen) ..< body.endIndex])
        let headerBytes = Array(header)

        defer { AemiKernels.secureZero(&innerScratch) }
        innerScratch.removeAll(keepingCapacity: true)
        innerScratch.append(contentsOf: repeatElement(0 as UInt8, count: ctLen))
        do {
            switch aeadKey {
                case .aesGCM(let key):
                    try key.openInto(
                        nonce: nonceScratch,
                        ciphertext: ctSlice,
                        tag: tagSlice,
                        aad: headerBytes,
                        plaintext: &innerScratch
                    )
                case .chaChaPoly(let key):
                    try key.openInto(
                        nonce: nonceScratch,
                        ciphertext: ctSlice,
                        tag: tagSlice,
                        aad: headerBytes,
                        plaintext: &innerScratch
                    )
            }
        }
        catch {
            throw .badRecordMac
        }
        guard innerScratch.count <= TLSRecordLimits.maxInnerPlaintextLength else {
            throw .recordOverflow
        }
        guard let typeIndex = innerScratch.lastIndex(where: { $0 != 0 }) else {
            throw .missingContentType
        }
        guard let innerType = TLSContentType(rawValue: innerScratch[typeIndex]) else {
            throw .unknownContentType(innerScratch[typeIndex])
        }
        sequenceNumber += 1
        return (innerType, Array(innerScratch[0 ..< typeIndex]))
    }

    /// §5.3: `nonce = write_iv XOR (0-padded big-endian sequence)`, delegated to `XORNonceSequencer`.
    private mutating func buildNonce() {
        nonceSequencer?.deriveNonce(for: sequenceNumber, into: &nonceScratch)
    }
}
