//
//  PostQuantumSignatureTests.swift
//  HTTPTLSTests
//
//  Opt-in FIPS 204 ML-DSA TLS 1.3 signatures (`draft-ietf-tls-mldsa`) for private PKIs:
//  - ML-DSA-65 (`0x0905`) and ML-DSA-87 (`0x0906`) complete full 1-RTT TLS 1.3 handshakes
//    alongside X25519MLKEM768 key exchange and exchange application data.
//  - Opt-in only: default configurations do not offer ML-DSA, so an ML-DSA-only server rejects
//    a default client cleanly.
//  - Negative cases: tampered signatures and cross-parameter-set SPKI/scheme mismatches fail closed.
//

import Crypto
import SwiftASN1
import Testing

@testable internal import HTTPTLS

@Suite("Post-quantum TLS 1.3 signatures — opt-in ML-DSA-65 & ML-DSA-87")
struct PostQuantumSignatureTests {
    /// Minimal pinned-leaf chain validator for private ML-DSA PKIs (`swift-certificates` does not
    /// yet decode RFC 9881 ML-DSA SPKIs).
    private struct PinnedCertificateValidator: TLSClientChainValidator {
        let pinnedLeafDER: [UInt8]

        func validate(chainDER: [[UInt8]]) async -> TLSChainVerdict {
            guard chainDER.first == pinnedLeafDER else {
                return .rejected(.untrustedRoot)
            }
            return .accepted
        }
    }

    /// Wraps an ML-DSA SPKI in a minimal RFC 5280 v3 DER Certificate structure signed with `signer`.
    @available(macOS 26.0, iOS 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *)
    private static func selfSignedMLDSACertificate(
        signer: TLSMLDSAPrivateKey,
        oid: ASN1ObjectIdentifier
    ) throws -> [UInt8] {
        var tbsSerializer = DER.Serializer()
        try tbsSerializer.appendConstructedNode(identifier: .sequence) { tbs in
            // [0] EXPLICIT version v3 (2)
            try tbs.appendConstructedNode(
                identifier: ASN1Identifier(tagWithNumber: 0, tagClass: .contextSpecific)
            ) { version in
                try version.serialize(2)
            }
            try tbs.serialize(1)  // serialNumber
            try tbs.appendConstructedNode(identifier: .sequence) { alg in
                try alg.serialize(oid)
            }
            // Issuer (empty RDNSequence), Validity (UTCTime notBefore / notAfter), Subject
            tbs.appendConstructedNode(identifier: .sequence) { _ in
                // Empty issuer RDNSequence for minimal test cert.
            }
            try tbs.appendConstructedNode(identifier: .sequence) { validity in
                let notBefore = try UTCTime(
                    year: 2_026, month: 1, day: 1, hours: 0, minutes: 0, seconds: 0
                )
                let notAfter = try UTCTime(
                    year: 2_028, month: 1, day: 1, hours: 0, minutes: 0, seconds: 0
                )
                try validity.serialize(notBefore)
                try validity.serialize(notAfter)
            }
            tbs.appendConstructedNode(identifier: .sequence) { _ in
                // Empty subject RDNSequence for minimal test cert.
            }
            // SubjectPublicKeyInfo (already DER-encoded)
            tbs.serializeRawBytes(signer.subjectPublicKeyInfoDER)
        }
        let tbsBytes = tbsSerializer.serializedBytes
        let sig = try signer.signature(over: tbsBytes, candidates: [signer.nativeScheme])

        var certSerializer = DER.Serializer()
        try certSerializer.appendConstructedNode(identifier: .sequence) { cert in
            cert.serializeRawBytes(tbsBytes)
            try cert.appendConstructedNode(identifier: .sequence) { alg in
                try alg.serialize(oid)
            }
            try cert.serialize(ASN1BitString(bytes: ArraySlice(sig.bytes)))
        }
        return certSerializer.serializedBytes
    }

    @Test("ML-DSA schemes are opt-in: excluded from default client and server configurations")
    func mldsaIsOptInByDefault() {
        let serverDefaults = TLSServerConfiguration().signatureSchemes
        let clientDefaults = TLSClientConfiguration(serverName: nil, trustRootsDER: [])
            .signatureSchemes
        #expect(!serverDefaults.contains(.mldsa65))
        #expect(!serverDefaults.contains(.mldsa87))
        #expect(!clientDefaults.contains(.mldsa65))
        #expect(!clientDefaults.contains(.mldsa87))
    }

    @Test(
        "ML-DSA-65 and ML-DSA-87 complete full post-quantum TLS 1.3 handshakes and exchange data",
        .enabled(
            if: TLSSignatureScheme.isMLDSAAvailable,
            "ML-DSA requires macOS 26+ or swift-crypto"
        ),
        arguments: [TLSSignatureScheme.mldsa65, .mldsa87]
    )
    func mldsaHandshakeAndApplicationData(scheme: TLSSignatureScheme) async throws {
        guard #available(macOS 26.0, iOS 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *) else {
            return
        }
        let signer: TLSMLDSAPrivateKey =
            switch scheme {
                case .mldsa65:
                    .mldsa65(try MLDSA65.PrivateKey())
                default:
                    .mldsa87(try MLDSA87.PrivateKey())
            }
        let oid = scheme == .mldsa65 ? TLSMLDSAPrivateKey.mldsa65OID : TLSMLDSAPrivateKey.mldsa87OID
        let leafDER = try Self.selfSignedMLDSACertificate(signer: signer, oid: oid)
        let identity = try TLSCertificateIdentity(certificateChainDER: [leafDER], signer: signer)

        var serverConfig = TLSServerConfiguration()
        serverConfig.signatureSchemes = [scheme]
        serverConfig.postQuantumOnly = true
        var server = TLSServerConnection(configuration: serverConfig, identity: identity)

        var clientConfig = TLSClientConfiguration(serverName: "pq-pki.test", trustRootsDER: [])
        clientConfig.signatureSchemes = [scheme]
        clientConfig.postQuantumOnly = true
        clientConfig.serverChainValidator = PinnedCertificateValidator(pinnedLeafDER: leafDER)
        var client = try TLSClientConnection(configuration: clientConfig)
        try client.start()

        for _ in 0 ..< 6 where server.state != .connected || client.state != .connected {
            let c2s = client.outboundBytes()
            if !c2s.isEmpty { _ = try await server.receive(c2s) }
            let s2c = server.outboundBytes()
            if !s2c.isEmpty { _ = try await client.receive(s2c) }
        }

        #expect(server.state == .connected)
        #expect(client.state == .connected)
        #expect(server.negotiated?.group == .x25519MLKEM768)
        #expect(client.negotiated?.group == .x25519MLKEM768)

        let payload = Array("post-quantum-mldsa-ok".utf8)
        try client.send(applicationData: payload)
        let received = try await server.receive(client.outboundBytes())
        #expect(received.contains(.applicationData(payload)))
    }

    @Test(
        "ML-DSA verifier rejects tampered signatures and cross-parameter-set SPKI mismatches",
        .enabled(
            if: TLSSignatureScheme.isMLDSAAvailable,
            "ML-DSA requires macOS 26+ or swift-crypto"
        )
    )
    func mldsaVerifierFailsClosed() throws {
        guard #available(macOS 26.0, iOS 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *) else {
            return
        }
        let key65 = TLSMLDSAPrivateKey.mldsa65(try MLDSA65.PrivateKey())
        let key87 = TLSMLDSAPrivateKey.mldsa87(try MLDSA87.PrivateKey())
        let content = TLSCertificateVerify.signedContent(
            context: TLSCertificateVerify.serverContext,
            transcriptHash: [UInt8](repeating: 0xAB, count: 32)
        )
        let sig65 = try key65.signature(over: content, candidates: [.mldsa65])
        let verifier = TLSECDSACertificateVerifier()

        #expect(
            verifier.verify(
                scheme: .mldsa65,
                signature: sig65.bytes,
                content: content,
                subjectPublicKeyInfoDER: key65.subjectPublicKeyInfoDER
            )
        )

        // Tampered byte in signature must fail.
        var tampered = sig65.bytes
        tampered[tampered.count / 2] ^= 0xFF
        #expect(
            !verifier.verify(
                scheme: .mldsa65,
                signature: tampered,
                content: content,
                subjectPublicKeyInfoDER: key65.subjectPublicKeyInfoDER
            )
        )

        // Cross-algorithm mismatch: ML-DSA-65 signature checked under .mldsa87 or with ML-DSA-87 SPKI.
        #expect(
            !verifier.verify(
                scheme: .mldsa87,
                signature: sig65.bytes,
                content: content,
                subjectPublicKeyInfoDER: key65.subjectPublicKeyInfoDER
            )
        )
        #expect(
            !verifier.verify(
                scheme: .mldsa65,
                signature: sig65.bytes,
                content: content,
                subjectPublicKeyInfoDER: key87.subjectPublicKeyInfoDER
            )
        )

        // Default client not offering ML-DSA fails against ML-DSA signer.
        #expect(throws: TLSIdentityError.self) {
            _ = try key65.signature(over: content, candidates: [.ecdsaSecp256r1Sha256, .ed25519])
        }
    }
}
