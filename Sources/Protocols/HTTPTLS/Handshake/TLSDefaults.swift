//
//  TLSDefaults.swift
//  HTTPTLS
//
//  The negotiation defaults both connection roles start from (RFC 8446 §9.1 mandatory-to-implement
//  suites first).
//

/// Default TLS 1.3 negotiation preferences shared by client and server configurations.
enum TLSDefaults {
    /// All three §B.4 suites, AES-128-GCM first per §9.1's mandatory-to-implement.
    static let cipherSuites: [TLSCipherSuite] = [
        .aes128GcmSha256, .aes256GcmSha384, .chaCha20Poly1305Sha256
    ]
    /// The implemented §4.2.7 groups — hybrid post-quantum groups first when ML-KEM is available
    /// on the runtime (macOS 26+ / Linux swift-crypto), falling back cleanly to X25519 and P-256.
    static var groups: [TLSNamedGroup] {
        if TLSNamedGroup.isMLKEMAvailable {
            return [.x25519MLKEM768, .secp256r1MLKEM768, .x25519, .secp256r1]
        }
        return [.x25519, .secp256r1]
    }

    /// `groups`, narrowed to post-quantum hybrids when `postQuantumOnly` is set.
    static func activeGroups(
        from groups: [TLSNamedGroup],
        postQuantumOnly: Bool
    ) -> [TLSNamedGroup] {
        postQuantumOnly ? groups.filter(\.isPostQuantumHybrid) : groups
    }
}
