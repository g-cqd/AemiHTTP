//
//  TLSSystemEntropy.swift
//  HTTPTLS
//
//  The production ``TLSServerEntropy``: ephemeral keys come straight from swift-crypto's key
//  generators (never hand-rolled scalars), and the server random / ticket obfuscator from the
//  standard library's `SystemRandomNumberGenerator` — the platform CSPRNG (`arc4random_buf` /
//  `getrandom`), which is the stdlib's documented cryptographically-secure default.
//

internal import Crypto

/// The default entropy source: platform CSPRNG + swift-crypto key generation.
public struct TLSSystemEntropy: TLSServerEntropy {
    /// Creates the system entropy source.
    public init() {
        // Stateless — generators are drawn fresh per call.
    }

    /// 32 CSPRNG octets for the ServerHello random (§4.1.3).
    public func serverRandom() -> [UInt8] {
        var generator = SystemRandomNumberGenerator()
        var bytes: [UInt8] = []
        bytes.reserveCapacity(32)
        for _ in 0 ..< 4 {
            var word = generator.next() as UInt64
            for _ in 0 ..< 8 {
                bytes.append(UInt8(truncatingIfNeeded: word))
                word >>= 8
            }
        }
        return bytes
    }

    /// A fresh swift-crypto private key for the group, as raw octets.
    ///
    /// For hybrid ML-KEM-768 groups, returns the 64-octet FIPS 203 seed `d||z` followed by the
    /// 32-octet classical ECDHE private key (96 octets total).
    public func ephemeralPrivateKey(for group: TLSNamedGroup) -> [UInt8] {
        switch group {
            case .secp256r1:
                return [UInt8](P256.KeyAgreement.PrivateKey().rawRepresentation)
            case .x25519MLKEM768:
                let seed = mlkem768Seed()
                return seed + [UInt8](Curve25519.KeyAgreement.PrivateKey().rawRepresentation)
            case .secp256r1MLKEM768:
                let seed = mlkem768Seed()
                return seed + [UInt8](P256.KeyAgreement.PrivateKey().rawRepresentation)
            default:
                return [UInt8](Curve25519.KeyAgreement.PrivateKey().rawRepresentation)
        }
    }

    private func mlkem768Seed() -> [UInt8] {
        #if canImport(CryptoKit)
            if #available(macOS 26.0, iOS 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *),
                let key = try? MLKEM768.PrivateKey()
            {
                return [UInt8](key.seedRepresentation)
            }
        #else
            if let key = try? MLKEM768.PrivateKey() {
                return [UInt8](key.seedRepresentation)
            }
        #endif
        return serverRandom() + serverRandom()
    }

    /// A CSPRNG §4.6.1 `ticket_age_add` (full 32-bit range, unbiased).
    public func ticketAgeAdd() -> UInt32 {
        var generator = SystemRandomNumberGenerator()
        return UInt32(truncatingIfNeeded: generator.next() as UInt64)
    }
}
