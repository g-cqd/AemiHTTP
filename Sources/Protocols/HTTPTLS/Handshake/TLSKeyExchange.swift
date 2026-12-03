//
//  TLSKeyExchange.swift
//  HTTPTLS
//
//  RFC 8446 §4.2.8.2/§7.4 & draft-ietf-tls-ecdhe-mlkem — classical ECDHE (X25519, secp256r1)
//  plus NIST FIPS 203 hybrid post-quantum KEM key exchanges (`X25519MLKEM768` 0x11EC and
//  `SecP256r1MLKEM768` 0x11EB) via swift-crypto / CryptoKit.
//
//  Wire layouts (draft-ietf-tls-ecdhe-mlkem §4.1):
//  - X25519MLKEM768 (0x11EC):
//      client share (1216 B): MLKEM768_ek (1184) || X25519_pub (32)
//      server share (1120 B): MLKEM768_ct (1088) || X25519_pub (32)
//      shared secret (64 B):  MLKEM768_ss (32)   || X25519_ss  (32)
//  - SecP256r1MLKEM768 (0x11EB):
//      client share (1249 B): P256_pub (65)      || MLKEM768_ek (1184)
//      server share (1153 B): P256_pub (65)      || MLKEM768_ct (1088)
//      shared secret (64 B):  P256_ss  (32)      || MLKEM768_ss (32)
//

internal import AemiKernels
internal import Crypto

/// The §7.4 key-exchange leg for classical ECDHE and FIPS 203 hybrid KEM groups.
enum TLSKeyExchange {
    private static let mlkem768SeedLength = 64
    private static let mlkem768PublicKeyLength = 1_184
    private static let mlkem768CiphertextLength = 1_088

    /// Derives the client's `KeyShareEntry.key_exchange` octets for `group` from `privateKey`.
    static func clientPublicShare(
        group: TLSNamedGroup, privateKey: [UInt8]
    ) throws(TLSHandshakeError) -> [UInt8] {
        switch group {
            case .x25519:
                return try x25519PublicShare(privateKey)
            case .secp256r1:
                return try p256PublicShare(privateKey)
            case .x25519MLKEM768:
                let (seed, classicalKey) = try splitHybridPrivateKey(privateKey, group: group)
                let mlkemPub = try mlkem768PublicKey(seed: seed)
                let x25519Pub = try x25519PublicShare(classicalKey)
                return mlkemPub + x25519Pub
            case .secp256r1MLKEM768:
                let (seed, classicalKey) = try splitHybridPrivateKey(privateKey, group: group)
                let p256Pub = try p256PublicShare(classicalKey)
                let mlkemPub = try mlkem768PublicKey(seed: seed)
                return p256Pub + mlkemPub
            default:
                throw .internalError("unimplemented group \(group.rawValue)")
        }
    }

    /// Server-side key exchange: validates `clientShare`, performs ECDHE + (for hybrid groups)
    /// ML-KEM encapsulation, and returns both the server's `KeyShareEntry` bytes and the TLS 1.3
    /// shared secret (64 B for hybrid KEMs, 32 B for classical ECDHE).
    static func serverRespond(
        group: TLSNamedGroup,
        privateKey: [UInt8],
        clientShare: [UInt8]
    ) throws(TLSHandshakeError) -> (serverShare: [UInt8], sharedSecret: SymmetricKey) {
        guard clientShare.count == group.clientKeyShareLength else {
            throw .illegalParameter("key_exchange length for group \(group.rawValue)")
        }
        switch group {
            case .x25519:
                let secret = try x25519Agreement(privateKey: privateKey, peerShare: clientShare)
                let share = try x25519PublicShare(privateKey)
                return (share, SymmetricKey(data: secret))
            case .secp256r1:
                let secret = try p256Agreement(privateKey: privateKey, peerShare: clientShare)
                let share = try p256PublicShare(privateKey)
                return (share, SymmetricKey(data: secret))
            case .x25519MLKEM768:
                let (_, classicalKey) = try splitHybridPrivateKey(privateKey, group: group)
                let mlkemEk = Array(clientShare[0 ..< mlkem768PublicKeyLength])
                let x25519Peer = Array(clientShare[mlkem768PublicKeyLength...])
                let (ct, mlkemSecret) = try mlkem768Encapsulate(publicKeyBytes: mlkemEk)
                let x25519Secret = try x25519Agreement(
                    privateKey: classicalKey, peerShare: x25519Peer
                )
                let x25519Pub = try x25519PublicShare(classicalKey)
                return (
                    ct + x25519Pub, combineSecrets(mlkemSecret, SymmetricKey(data: x25519Secret))
                )
            case .secp256r1MLKEM768:
                let (_, classicalKey) = try splitHybridPrivateKey(privateKey, group: group)
                let p256Peer = Array(clientShare[0 ..< 65])
                let mlkemEk = Array(clientShare[65...])
                let p256Secret = try p256Agreement(privateKey: classicalKey, peerShare: p256Peer)
                let (ct, mlkemSecret) = try mlkem768Encapsulate(publicKeyBytes: mlkemEk)
                let p256Pub = try p256PublicShare(classicalKey)
                return (p256Pub + ct, combineSecrets(SymmetricKey(data: p256Secret), mlkemSecret))
            default:
                throw .internalError("unimplemented group \(group.rawValue)")
        }
    }

    /// Client-side completion: validates `serverShare`, performs ECDHE + (for hybrid groups)
    /// ML-KEM decapsulation, and returns the TLS 1.3 shared secret.
    static func clientSharedSecret(
        group: TLSNamedGroup,
        privateKey: [UInt8],
        serverShare: [UInt8]
    ) throws(TLSHandshakeError) -> SymmetricKey {
        guard serverShare.count == group.serverKeyShareLength else {
            throw .illegalParameter("server key_exchange length for group \(group.rawValue)")
        }
        switch group {
            case .x25519:
                let secret = try x25519Agreement(privateKey: privateKey, peerShare: serverShare)
                return SymmetricKey(data: secret)
            case .secp256r1:
                let secret = try p256Agreement(privateKey: privateKey, peerShare: serverShare)
                return SymmetricKey(data: secret)
            case .x25519MLKEM768:
                let (seed, classicalKey) = try splitHybridPrivateKey(privateKey, group: group)
                let ct = Array(serverShare[0 ..< mlkem768CiphertextLength])
                let x25519Peer = Array(serverShare[mlkem768CiphertextLength...])
                let mlkemSecret = try mlkem768Decapsulate(seed: seed, ciphertext: ct)
                let x25519Secret = try x25519Agreement(
                    privateKey: classicalKey, peerShare: x25519Peer
                )
                return combineSecrets(mlkemSecret, SymmetricKey(data: x25519Secret))
            case .secp256r1MLKEM768:
                let (seed, classicalKey) = try splitHybridPrivateKey(privateKey, group: group)
                let p256Peer = Array(serverShare[0 ..< 65])
                let ct = Array(serverShare[65...])
                let p256Secret = try p256Agreement(privateKey: classicalKey, peerShare: p256Peer)
                let mlkemSecret = try mlkem768Decapsulate(seed: seed, ciphertext: ct)
                return combineSecrets(SymmetricKey(data: p256Secret), mlkemSecret)
            default:
                throw .internalError("unimplemented group \(group.rawValue)")
        }
    }

    /// Concatenates two secret halves into one `SymmetricKey` and wipes the temporary buffer via
    /// `AemiKernels.secureZero` (CWE-316).
    private static func combineSecrets(
        _ first: SymmetricKey, _ second: SymmetricKey
    ) -> SymmetricKey {
        var combined: [UInt8] = []
        combined.reserveCapacity(64)
        unsafe first.withUnsafeBytes { unsafe combined.append(contentsOf: $0) }
        unsafe second.withUnsafeBytes { unsafe combined.append(contentsOf: $0) }
        defer { AemiKernels.secureZero(&combined) }
        return SymmetricKey(data: combined)
    }

    private static func splitHybridPrivateKey(
        _ privateKey: [UInt8], group: TLSNamedGroup
    ) throws(TLSHandshakeError) -> (seed: [UInt8], classical: [UInt8]) {
        guard privateKey.count == mlkem768SeedLength + 32 else {
            throw .internalError("hybrid private key length for \(group.rawValue)")
        }
        return (
            Array(privateKey[0 ..< mlkem768SeedLength]), Array(privateKey[mlkem768SeedLength...])
        )
    }

    // MARK: Classical ECDHE

    private static func x25519PublicShare(
        _ privateKey: [UInt8]
    ) throws(TLSHandshakeError) -> [UInt8] {
        guard let key = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: privateKey)
        else {
            throw .internalError("x25519 private key")
        }
        return [UInt8](key.publicKey.rawRepresentation)
    }

    private static func p256PublicShare(_ privateKey: [UInt8]) throws(TLSHandshakeError) -> [UInt8]
    {
        guard let key = try? P256.KeyAgreement.PrivateKey(rawRepresentation: privateKey) else {
            throw .internalError("secp256r1 private key")
        }
        return [UInt8](key.publicKey.x963Representation)
    }

    private static func x25519Agreement(
        privateKey: [UInt8], peerShare: [UInt8]
    ) throws(TLSHandshakeError) -> SharedSecret {
        guard
            let key = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: privateKey),
            let peer = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: peerShare),
            let secret = try? key.sharedSecretFromKeyAgreement(with: peer),
            // §7.4.2 / RFC 7748 §6.1: an all-zero secret is a low-order share (GHSA-rch3-xxjq-365j).
            !(secret == [UInt8](repeating: 0, count: 32))
        else {
            throw .illegalParameter("x25519 key agreement")
        }
        return secret
    }

    private static func p256Agreement(
        privateKey: [UInt8], peerShare: [UInt8]
    ) throws(TLSHandshakeError) -> SharedSecret {
        guard
            let key = try? P256.KeyAgreement.PrivateKey(rawRepresentation: privateKey),
            let peer = try? P256.KeyAgreement.PublicKey(x963Representation: peerShare),
            let secret = try? key.sharedSecretFromKeyAgreement(with: peer)
        else {
            throw .illegalParameter("secp256r1 key agreement")
        }
        return secret
    }

    // MARK: NIST FIPS 203 ML-KEM-768

    private static func mlkem768PublicKey(seed: [UInt8]) throws(TLSHandshakeError) -> [UInt8] {
        #if canImport(CryptoKit)
            guard #available(macOS 26.0, iOS 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *) else {
                throw .internalError("ML-KEM-768 unavailable on this OS")
            }
            guard let key = try? MLKEM768.PrivateKey(seedRepresentation: seed, publicKey: nil)
            else {
                throw .internalError("ML-KEM-768 private key seed")
            }
            return [UInt8](key.publicKey.rawRepresentation)
        #else
            guard let key = try? MLKEM768.PrivateKey(seedRepresentation: seed, publicKey: nil)
            else {
                throw .internalError("ML-KEM-768 private key seed")
            }
            return [UInt8](key.publicKey.rawRepresentation)
        #endif
    }

    private static func mlkem768Encapsulate(
        publicKeyBytes: [UInt8]
    ) throws(TLSHandshakeError) -> (ciphertext: [UInt8], sharedSecret: SymmetricKey) {
        #if canImport(CryptoKit)
            guard #available(macOS 26.0, iOS 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *) else {
                throw .internalError("ML-KEM-768 unavailable on this OS")
            }
            guard let pub = try? MLKEM768.PublicKey(rawRepresentation: publicKeyBytes),
                let result = try? pub.encapsulate()
            else {
                throw .illegalParameter("ML-KEM-768 encapsulation key")
            }
            return ([UInt8](result.encapsulated), result.sharedSecret)
        #else
            guard let pub = try? MLKEM768.PublicKey(rawRepresentation: publicKeyBytes),
                let result = try? pub.encapsulate()
            else {
                throw .illegalParameter("ML-KEM-768 encapsulation key")
            }
            return ([UInt8](result.encapsulated), result.sharedSecret)
        #endif
    }

    private static func mlkem768Decapsulate(
        seed: [UInt8], ciphertext: [UInt8]
    ) throws(TLSHandshakeError) -> SymmetricKey {
        #if canImport(CryptoKit)
            guard #available(macOS 26.0, iOS 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *) else {
                throw .internalError("ML-KEM-768 unavailable on this OS")
            }
            guard let key = try? MLKEM768.PrivateKey(seedRepresentation: seed, publicKey: nil),
                let secret = try? key.decapsulate(ciphertext)
            else {
                throw .illegalParameter("ML-KEM-768 ciphertext")
            }
            return secret
        #else
            guard let key = try? MLKEM768.PrivateKey(seedRepresentation: seed, publicKey: nil),
                let secret = try? key.decapsulate(ciphertext)
            else {
                throw .illegalParameter("ML-KEM-768 ciphertext")
            }
            return secret
        #endif
    }
}
