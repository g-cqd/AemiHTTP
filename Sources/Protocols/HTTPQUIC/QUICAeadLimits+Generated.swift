//
//  QUICAeadLimits+Generated.swift
//  HTTPQUIC
//
//  GENERATED FILE — DO NOT EDIT BY HAND.
//  Source of truth: `docs/formal/specs/protocol_models.json`
//  Regenerate with: `python3 scripts/generate-formal-models.py`
//

/// RFC 9000 §12.3 & RFC 9001 §6.6 packet-number and AEAD safety bounds generated from the
/// canonical formal specification (`docs/formal/quic_aead_limits_and_key_update.smt2`).
///
internal import Contracts

@Proof(.realizes, .smt2("quic_aead_limits_and_key_update"))
enum QUICFormalLimits {
    /// RFC 9000 §12.3 maximum valid packet number (`2^62 - 1`).
    static let maxPacketNumber: UInt64 = 4_611_686_018_427_387_903
    /// RFC 9001 §6.6 AES-GCM confidentiality limit (`2^23` encrypted packets per key phase).
    static let aesGcmConfidentialityLimit: UInt64 = 8_388_608
    /// RFC 9001 §6.6 ChaCha20-Poly1305 confidentiality limit (`2^62` encrypted packets per key phase).
    static let chaChaConfidentialityLimit: UInt64 = 4_611_686_018_427_387_904
    /// RFC 9001 §6.6 AES-GCM integrity limit (`2^52` failed decryptions per connection).
    static let aesGcmIntegrityLimit: UInt64 = 4_503_599_627_370_496
    /// RFC 9001 §6.6 ChaCha20-Poly1305 integrity limit (`2^36` failed decryptions per connection).
    static let chaChaIntegrityLimit: UInt64 = 68_719_476_736
    /// RFC 9000 §20.1 `AEAD_LIMIT_REACHED` transport error code (`0x0f`).
    static let aeadLimitReachedRawValue: UInt64 = 15
}
