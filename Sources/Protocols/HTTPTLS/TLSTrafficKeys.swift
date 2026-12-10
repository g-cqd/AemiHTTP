//
//  TLSTrafficKeys.swift
//  HTTPTLS
//
//  RFC 8446 §7.3 — one direction's record-protection material, derived from a traffic secret:
//
//      write_key = HKDF-Expand-Label(Secret, "key", "", key_length)
//      write_iv  = HKDF-Expand-Label(Secret, "iv",  "", iv_length)
//
//  The IV is stored inside an `AemiKernels.SecretBox` (`mlock`-pinned, CoW-immune, wiped via
//  `AemiKernels.secureZero` on `deinit`, and redacted from string descriptions).
//

internal import AemiKernels
public import Crypto

/// One direction's §7.3 traffic keys: the AEAD key and the §5.3 per-record-nonce IV.
public struct TLSTrafficKeys: Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    /// The AEAD write/read key (`"key"` expansion, §7.3).
    let key: SymmetricKey
    /// The static nonce IV (`"iv"` expansion, §7.3) held in an auto-zeroizing `SecretBox`.
    let ivBox: SecretBox

    /// Copies out the IV bytes on demand (primarily for RFC 8448 vector tests).
    var ivBytes: [UInt8] {
        ivBox.withSpan { span in
            var out = [UInt8](repeating: 0, count: span.count)
            for i in 0 ..< span.count { out[i] = span[i] }
            return out
        }
    }

    /// Redacted textual description (never exposes key or IV bytes).
    public var description: String { "<TLSTrafficKeys redacted>" }

    /// Redacted debug description (never exposes key or IV bytes).
    public var debugDescription: String { description }

    /// Derives the key/IV pair for `suite` from a §7.1 traffic secret.
    public init(suite: TLSCipherSuite, trafficSecret: SymmetricKey) {
        let hash = suite.hash
        key = hash.expandLabel(trafficSecret, label: "key", context: [], length: suite.keyLength)
        let ivKey = hash.expandLabel(
            trafficSecret, label: "iv", context: [], length: suite.ivLength
        )
        // SAFETY: §5.3's per-record nonce is `iv XOR sequence`, which needs the IV as octets;
        // materialized once per key installation, immediately moved into `SecretBox(taking:)`
        // which wipes the temporary array via `AemiKernels.secureZero`.
        var rawIV = unsafe ivKey.withUnsafeBytes { unsafe [UInt8]($0) }
        ivBox = SecretBox(taking: &rawIV)
    }
}
