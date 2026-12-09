//
//  TLSMLDSAPrivateKey.swift
//  HTTPTLS
//
//  Opt-in post-quantum TLS 1.3 CertificateVerify signers for private PKIs
//  (FIPS 204 / RFC 9881 / draft-ietf-tls-mldsa): ML-DSA-65 (`0x0905`) and ML-DSA-87 (`0x0906`).
//  Pure ML-DSA signs the RFC 8446 §4.4.3 `CertificateVerify` content directly with an empty
//  context string. Requires macOS 26+ (CryptoKit) or Linux (swift-crypto).
//

public import Crypto
internal import SwiftASN1

/// An opt-in FIPS 204 ML-DSA private key that signs TLS 1.3 `CertificateVerify`
/// (`draft-ietf-tls-mldsa`).
///
/// ML-DSA schemes are not offered by default in ``TLSServerConfiguration/signatureSchemes`` or
/// ``TLSClientConfiguration/signatureSchemes``; private PKIs opt in by adding `.mldsa65` or
/// `.mldsa87` to both sides' `signatureSchemes`.
@available(macOS 26.0, iOS 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *)
public enum TLSMLDSAPrivateKey: Sendable, TLSIdentitySigner {
    /// An ML-DSA-65 private key — signs `mldsa65(0x0905)` (FIPS 204, NIST security level 3).
    case mldsa65(MLDSA65.PrivateKey)
    /// An ML-DSA-87 private key — signs `mldsa87(0x0906)` (FIPS 204, NIST security level 5).
    case mldsa87(MLDSA87.PrivateKey)

    /// `id-ml-dsa-65` (`2.16.840.1.101.3.4.3.18`, RFC 9881 §2).
    static let mldsa65OID: ASN1ObjectIdentifier = [2, 16, 840, 1, 101, 3, 4, 3, 18]
    /// `id-ml-dsa-87` (`2.16.840.1.101.3.4.3.19`, RFC 9881 §2).
    static let mldsa87OID: ASN1ObjectIdentifier = [2, 16, 840, 1, 101, 3, 4, 3, 19]

    /// The DER-encoded OID content bytes for `id-ml-dsa-65` (`60 86 48 01 65 03 04 03 12`).
    static let mldsa65OIDBytes: [UInt8] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12]
    /// The DER-encoded OID content bytes for `id-ml-dsa-87` (`60 86 48 01 65 03 04 03 13`).
    static let mldsa87OIDBytes: [UInt8] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13]

    /// The `draft-ietf-tls-mldsa` signature scheme this key signs.
    public var nativeScheme: TLSSignatureScheme {
        switch self {
            case .mldsa65:
                .mldsa65
            case .mldsa87:
                .mldsa87
        }
    }

    /// The RFC 9881 §3 `SubjectPublicKeyInfo` DER (`SEQUENCE { SEQUENCE { OID }, BIT STRING key }`).
    public var subjectPublicKeyInfoDER: [UInt8] {
        switch self {
            case .mldsa65(let key):
                TLSPrivateKey.subjectPublicKeyInfo(
                    oid: Self.mldsa65OID,
                    rawPublicKey: Array(key.publicKey.rawRepresentation)
                )
            case .mldsa87(let key):
                TLSPrivateKey.subjectPublicKeyInfo(
                    oid: Self.mldsa87OID,
                    rawPublicKey: Array(key.publicKey.rawRepresentation)
                )
        }
    }

    /// Signs `content` directly under pure ML-DSA (empty context, `draft-ietf-tls-mldsa`) when
    /// the peer offered ``nativeScheme``.
    public func signature(
        over content: [UInt8], candidates: [TLSSignatureScheme]
    ) throws(TLSIdentityError) -> TLSSignature {
        guard candidates.contains(nativeScheme) else {
            throw .noCommonSignatureScheme(offered: candidates)
        }
        let bytes: [UInt8]
        do {
            switch self {
                case .mldsa65(let key):
                    bytes = [UInt8](try key.signature(for: content))
                case .mldsa87(let key):
                    bytes = [UInt8](try key.signature(for: content))
            }
        }
        catch {
            throw .noCommonSignatureScheme(offered: candidates)
        }
        return TLSSignature(scheme: nativeScheme, bytes: bytes)
    }
}
