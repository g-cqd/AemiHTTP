// swiftlint:disable sorted_imports - swift-format sorts underscore-prefixed modules last
import Crypto
import Foundation
import HTTPAuth
import HTTPCore
import HTTPServer
import Testing
import _CryptoExtras

// swiftlint:enable sorted_imports

@Suite("RFC 9421 — HTTP Message Signatures")
struct HTTPMessageSignatureTests {
    @Test("verifies official RFC 9421 Appendix B.2.6 Ed25519 test vector")
    func rfc9421AppendixB26Ed25519Vector() throws {
        // RFC 9421 Appendix B.1.4 `test-key-ed25519` 32-byte raw public key
        let pubKeyBytes = try #require(
            Base64.decode(
                Array("AprGYnEYdfNEIRFhPlOP2OGo2tlMLMa0Cp0xgn0IF7M=".utf8),
                alphabet: .standard,
                padded: true
            )
        )
        let pubKey = try Curve25519.Signing.PublicKey(rawRepresentation: pubKeyBytes)

        var req = HTTPRequest(
            method: .post,
            scheme: "https",
            authority: "example.com",
            path: "/foo?param=Value&Pet=dog"
        )
        _ = req.headerFields.setValue("Tue, 20 Apr 2021 02:07:55 GMT", for: .date)
        _ = req.headerFields.setValue("application/json", for: .contentType)
        _ = req.headerFields.setValue(
            "sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:",
            for: .contentDigest
        )
        _ = req.headerFields.setValue("18", for: .contentLength)
        _ = req.headerFields.setValue(
            #"sig-b26=("date" "@method" "@path" "@authority" "content-type" "#
                + #""content-length");created=1618884473;keyid="test-key-ed25519""#,
            for: .signatureInput
        )
        _ = req.headerFields.setValue(
            #"sig-b26=:y54/CwM9TKuCWBBKpj0zU6p/bxxMebpn8Uz5bbiES0gIrnb1QTqimpifPOFhaIsPHuzAou+8YAm762qrtoiGCw==:"#,
            for: .signature
        )

        // Verify exact RFC 9421 Appendix B.2.6 signature base construction!
        let inputDict = try StructuredFields.parseDictionary(
            try #require(req.headerFields[.signatureInput])
        )
        guard case .innerList(let innerList) = inputDict[0].value else {
            Issue.record("expected inner list")
            return
        }
        let base = try HTTPMessageSignature.signatureBase(for: .request(req), innerList: innerList)
        let expectedBase = [
            #""date": Tue, 20 Apr 2021 02:07:55 GMT"#,
            #""@method": POST"#,
            #""@path": /foo"#,
            #""@authority": example.com"#,
            #""content-type": application/json"#,
            #""content-length": 18"#,
            #""@signature-params": ("date" "@method" "@path" "@authority" "content-type" "#
                + #""content-length");created=1618884473;keyid="test-key-ed25519""#
        ]
        .joined(separator: "\n")
        #expect(String(decoding: base, as: Unicode.UTF8.self) == expectedBase)

        // Derive Ed25519 key pair from official RFC 9421 Appendix B.1.4 `test-key-ed25519` private seed
        // Sign with private key and verify round-trip with pubKey as well:
        let privKeyBytes = try #require(
            Base64.decode(
                Array("n4Ni-HpISpVObnQMW0wOhCKROaIKqKtW_2ZYb2ppeTM".utf8),
                alphabet: .urlSafe,
                padded: false
            )
        )
        let privKey = try Curve25519.Signing.PrivateKey(rawRepresentation: privKeyBytes)
        #expect(Array(privKey.publicKey.rawRepresentation) == pubKeyBytes)

        var signedReq = HTTPRequest(
            method: .post,
            scheme: "https",
            authority: "example.com",
            path: "/foo?param=Value&Pet=dog"
        )
        _ = signedReq.headerFields.setValue("Tue, 20 Apr 2021 02:07:55 GMT", for: .date)
        _ = signedReq.headerFields.setValue("application/json", for: .contentType)
        _ = signedReq.headerFields.setValue("18", for: .contentLength)
        try HTTPMessageSignature.sign(
            &signedReq,
            label: "sig-b26",
            components: [
                .field(.date), .method, .path, .authority,
                .field(.contentType), .field(.contentLength)
            ],
            key: .ed25519(privKey),
            parameters: .init(created: 1_618_884_473, keyID: "test-key-ed25519")
        )
        // Verify the external RFC 8032 deterministic Ed25519 signature on `req` (portable across
        // both deterministic BoringSSL on Linux and hedged Ed25519 in Apple CryptoKit).
        let verifiedDeterministic = try HTTPMessageSignature.verify(
            req,
            label: "sig-b26",
            requiredComponents: ["@method", "@path", "@authority", "date"],
            now: 1_618_884_500
        ) { keyID, _ in
            keyID == "test-key-ed25519" ? .ed25519(pubKey) : nil
        }
        #expect(verifiedDeterministic.label == "sig-b26")
        #expect(signedReq.headerFields[.signature]?.hasPrefix("sig-b26=:") == true)
        let verified = try HTTPMessageSignature.verify(
            signedReq,
            label: "sig-b26",
            requiredComponents: ["@method", "@path", "@authority", "date"],
            now: 1_618_884_500
        ) { keyID, _ in
            keyID == "test-key-ed25519" ? .ed25519(pubKey) : nil
        }
        #expect(verified.label == "sig-b26")
        #expect(verified.parameters.keyID == "test-key-ed25519")
    }

    @Test("round-trips Ed25519, ECDSA P-256, ECDSA P-384, RSA-PSS-SHA512, and HMAC-SHA256")
    func allAlgorithmsRoundTrip() throws {
        let edPriv = Curve25519.Signing.PrivateKey()
        let p256Priv = P256.Signing.PrivateKey()
        let p384Priv = P384.Signing.PrivateKey()
        let rsaPriv = try _RSA.Signing.PrivateKey(keySize: .bits2048)
        let hmacKey = SymmetricKey(size: .bits256)

        let pairs: [(String, HTTPMessageSignature.SigningKey, HTTPMessageSignature.VerifyingKey)] =
            [
                ("ed", .ed25519(edPriv), .ed25519(edPriv.publicKey)),
                ("p256", .ecdsaP256SHA256(p256Priv), .ecdsaP256SHA256(p256Priv.publicKey)),
                ("p384", .ecdsaP384SHA384(p384Priv), .ecdsaP384SHA384(p384Priv.publicKey)),
                ("rsa", .rsaPSSSHA512(rsaPriv), .rsaPSSSHA512(rsaPriv.publicKey)),
                ("hmac", .hmacSHA256(hmacKey), .hmacSHA256(hmacKey))
            ]

        let now: Int64 = 1_700_000_000
        for (kid, signKey, verifyKey) in pairs {
            var req = HTTPRequest(
                method: .query,
                scheme: "https",
                authority: "api.example.test",
                path: "/v1/search?q=swift"
            )
            let body = Array(#"{"term":"rfc9421"}"#.utf8)
            _ = req.headerFields.setValue(
                DigestMiddleware.headerValue(for: body, algorithm: .sha256),
                for: .contentDigest
            )
            try HTTPMessageSignature.sign(
                &req,
                label: "sig1",
                components: [.method, .authority, .path, .query, .field(.contentDigest)],
                key: signKey,
                parameters: .init(
                    created: now,
                    expires: now + 300,
                    nonce: "n-\(kid)",
                    alg: signKey.algorithm.rawValue,
                    keyID: kid
                )
            )

            let verified = try HTTPMessageSignature.verify(
                req,
                requiredComponents: ["@method", "content-digest"],
                maxAgeSeconds: 300,
                now: now + 10
            ) { _, _ in verifyKey }
            #expect(verified.parameters.keyID == kid)
            #expect(verified.parameters.nonce == "n-\(kid)")

            // Tampering any covered header MUST fail verification!
            var tampered = req
            _ = tampered.headerFields.setValue(
                "sha-256=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:",
                for: .contentDigest
            )
            #expect(throws: HTTPMessageSignature.Error.invalidSignature) {
                _ = try HTTPMessageSignature.verify(tampered, now: now + 10) { _, _ in verifyKey }
            }
        }
    }

    @Test("verifies response signatures covering @status and ;req request components")
    func responseSignatureWithReqComponent() throws {
        let key = Curve25519.Signing.PrivateKey()
        let req = HTTPRequest(
            method: .post, scheme: "https", authority: "shop.example", path: "/orders"
        )
        var res = HTTPResponse(status: .created)
        _ = res.headerFields.setValue("application/json", for: .contentType)
        var reqMethodParams = StructuredFields.Parameters()
        reqMethodParams.set("req", to: .boolean(true))

        try HTTPMessageSignature.sign(
            &res,
            request: req,
            components: [
                .status,
                .field(.contentType),
                HTTPMessageSignature.Component("@method", parameters: reqMethodParams)
            ],
            key: .ed25519(key),
            parameters: .init(created: 1_700_000_000, keyID: "srv-1")
        )
        let verified = try HTTPMessageSignature.verify(
            res,
            request: req,
            requiredComponents: ["@status", "@method"],
            now: 1_700_000_005
        ) { _, _ in .ed25519(key.publicKey) }
        #expect(verified.parameters.keyID == "srv-1")
    }

    @Test(
        "HTTPMessageSignatureMiddleware enforces signatures, freshness, and populates RequestContext"
    )
    func signatureMiddlewareEnforcesAndPopulatesContext() async throws {
        let key = Curve25519.Signing.PrivateKey()
        let now: Int64 = 1_700_000_000
        let middleware = HTTPMessageSignatureMiddleware(
            requiredComponents: ["@method", "@path", "content-digest"],
            maxAgeSeconds: 60,
            now: { now },
            resolveKey: { keyID, _ in
                keyID == "client-a" ? .ed25519(key.publicKey) : nil
            }
        )

        let handler = ClosureResponder { req, _, ctx in
            let verified = ctx[VerifiedMessageSignatureKey.self]
            let sub = req.headerFields[.xAuthSubject] ?? ""
            return ServerResponse(
                HTTPResponse(status: .ok),
                body: Array("\(sub):\(verified?.label ?? "none")".utf8)
            )
        }

        // 1. Valid signed request succeeds and populates both context & X-Auth-Subject
        var req = HTTPRequest(method: .post, path: "/webhooks")
        _ = req.headerFields.setValue(
            DigestMiddleware.headerValue(for: Array("ok".utf8), algorithm: .sha256),
            for: .contentDigest
        )
        try HTTPMessageSignature.sign(
            &req,
            components: [.method, .path, .field(.contentDigest)],
            key: .ed25519(key),
            parameters: .init(created: now - 10, expires: now + 50, keyID: "client-a")
        )
        let okRes = await middleware.respond(
            to: req, body: .collected(Array("ok".utf8)), context: RequestContext(), next: handler
        )
        #expect(okRes.head.status == .ok)
        #expect(String(decoding: okRes.body, as: Unicode.UTF8.self) == "client-a:sig1")

        // 2. Expired signature is rejected with 401
        var expiredReq = HTTPRequest(method: .post, path: "/webhooks")
        _ = expiredReq.headerFields.setValue(
            DigestMiddleware.headerValue(for: Array("ok".utf8), algorithm: .sha256),
            for: .contentDigest
        )
        try HTTPMessageSignature.sign(
            &expiredReq,
            components: [.method, .path, .field(.contentDigest)],
            key: .ed25519(key),
            parameters: .init(created: now - 500, expires: now - 100, keyID: "client-a")
        )
        let expRes = await middleware.respond(
            to: expiredReq,
            body: .collected(Array("ok".utf8)),
            context: RequestContext(),
            next: handler
        )
        #expect(expRes.head.status == .unauthorized)

        // 3. Unsigned request is rejected with 401
        let unsignedRes = await middleware.respond(
            to: HTTPRequest(method: .post, path: "/webhooks"),
            body: .collected([]),
            context: RequestContext(),
            next: handler
        )
        #expect(unsignedRes.head.status == .unauthorized)
    }
}
