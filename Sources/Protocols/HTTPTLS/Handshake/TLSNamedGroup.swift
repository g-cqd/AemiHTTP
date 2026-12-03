//
//  TLSNamedGroup.swift
//  HTTPTLS
//
//  RFC 8446 §4.2.7 — the `NamedGroup` registry. A struct over the raw value: a ClientHello may
//  legitimately offer groups this server does not implement (they are skipped during
//  negotiation, never a parse failure), and the §4.2.7 EncryptedExtensions hint may name groups
//  beyond the implemented set. The implemented key-exchange groups are exactly the two the
//  scope fixes: X25519 (RFC 7748) and secp256r1 (P-256), both via swift-crypto.
//

/// A TLS named group (RFC 8446 §4.2.7; unknown values are preserved for negotiation/hints).
public struct TLSNamedGroup: RawRepresentable, Sendable, Equatable, Hashable {
    /// The wire value (§4.2.7's `NamedGroup`).
    public let rawValue: UInt16

    /// Wraps a raw named-group value (unimplemented values survive parsing per §4.1.2).
    public init(rawValue: UInt16) {
        self.rawValue = rawValue
    }

    /// `secp256r1(0x0017)` — NIST P-256 (§4.2.7), via swift-crypto `P256.KeyAgreement`.
    public static let secp256r1 = Self(rawValue: 0x0017)
    /// `secp384r1(0x0018)` (§4.2.7) — recognized, not implemented for key exchange.
    public static let secp384r1 = Self(rawValue: 0x0018)
    /// `secp521r1(0x0019)` (§4.2.7) — recognized, not implemented for key exchange.
    public static let secp521r1 = Self(rawValue: 0x0019)
    /// `x25519(0x001D)` (RFC 7748, §4.2.7), via swift-crypto `Curve25519.KeyAgreement`.
    public static let x25519 = Self(rawValue: 0x001D)
    /// `x448(0x001E)` (§4.2.7) — recognized, not implemented for key exchange.
    public static let x448 = Self(rawValue: 0x001E)
    /// `ffdhe2048(0x0100)` (RFC 7919, §4.2.7) — recognized, not implemented.
    public static let ffdhe2048 = Self(rawValue: 0x0100)
    /// `SecP256r1MLKEM768(0x11EB)` (NIST FIPS 203 + `draft-ietf-tls-ecdhe-mlkem`) — hybrid
    /// post-quantum key exchange combining P-256 (65B) followed by ML-KEM-768 (1184B ek / 1088B ct).
    public static let secp256r1MLKEM768 = Self(rawValue: 0x11EB)
    /// `X25519MLKEM768(0x11EC)` (NIST FIPS 203 + `draft-ietf-tls-ecdhe-mlkem`) — hybrid post-quantum
    /// key exchange combining ML-KEM-768 (1184B ek / 1088B ct) followed by X25519 (32B).
    public static let x25519MLKEM768 = Self(rawValue: 0x11EC)

    /// Whether this named group is a hybrid post-quantum KEM group (NIST FIPS 203).
    public var isPostQuantumHybrid: Bool {
        self == .x25519MLKEM768 || self == .secp256r1MLKEM768
    }

    /// Whether ML-KEM-768 is available in the active crypto runtime (macOS 26+ CryptoKit or Linux
    /// swift-crypto / BoringSSL).
    public static var isMLKEMAvailable: Bool {
        #if canImport(CryptoKit)
            if #available(macOS 26.0, iOS 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *) {
                return true
            }
            return false
        #else
            return true
        #endif
    }

    /// Whether this build and OS can run the group's key exchange.
    public var isImplemented: Bool {
        switch self {
            case .x25519, .secp256r1:
                true
            case .x25519MLKEM768, .secp256r1MLKEM768:
                Self.isMLKEMAvailable
            default:
                false
        }
    }

    /// The client `KeyShareEntry.key_exchange` length for this group (for hybrid KEMs, the
    /// encapsulation key + ECDHE share).
    public var clientKeyShareLength: Int? {
        switch self {
            case .x25519:
                32
            case .secp256r1:
                65
            case .x25519MLKEM768:
                1_184 + 32
            case .secp256r1MLKEM768:
                65 + 1_184
            default:
                nil
        }
    }

    /// The server `KeyShareEntry.key_exchange` length for this group (for hybrid KEMs, the
    /// ciphertext + ECDHE share).
    public var serverKeyShareLength: Int? {
        switch self {
            case .x25519:
                32
            case .secp256r1:
                65
            case .x25519MLKEM768:
                1_088 + 32
            case .secp256r1MLKEM768:
                65 + 1_088
            default:
                nil
        }
    }

    /// The §4.2.8.2 length of a symmetric `KeyShareEntry.key_exchange` (alias of
    /// ``clientKeyShareLength`` for ECDHE groups).
    public var keyExchangeLength: Int? {
        clientKeyShareLength
    }
}
