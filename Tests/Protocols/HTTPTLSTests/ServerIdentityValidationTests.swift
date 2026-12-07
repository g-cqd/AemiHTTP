//
//  ServerIdentityValidationTests.swift
//  HTTPTLSTests
//
//  What a client accepts as a server's certificate beyond the path itself (found 2026-12-07 by a
//  TLS lab of locally minted certificates):
//
//  - an IP-literal host (`https://127.0.0.1`) was compared against DNS-name SANs only, so a
//    certificate naming the address in an `iPAddress` SAN never validated (RFC 6125 §1.7.2);
//  - extended key usage was not enforced, so a certificate restricted to client authentication
//    served as a server's (RFC 5280 §4.2.1.12), and a critical extended key usage failed every
//    chain as an unhandled critical extension.
//

import Testing
import X509

@testable internal import HTTPTLS

@Suite("Server identity — IP-literal hosts and extended key usage")
struct ServerIdentityValidationTests {
    private static let loopbackV4: [UInt8] = [127, 0, 0, 1]
    private static let loopbackV6: [UInt8] = Array(repeating: 0, count: 15) + [1]

    private static func verdict(
        leaf: TestPKI.Entity,
        root: TestPKI.Entity,
        host: String,
        intermediate: TestPKI.Entity? = nil,
        purpose: TLSCertificatePurpose? = .serverAuthentication
    ) async throws -> TLSChainVerdict {
        let validator = try TLSX509ChainValidator(
            rootsDER: [root.der],
            expectedHostname: host,
            requiredPurpose: purpose
        )
        let chain = [leaf.der] + (intermediate.map { [$0.der] } ?? [])
        return await validator.validate(chainDER: chain)
    }

    @Test(
        "an IP-literal host validates against the address in the leaf's IP SAN",
        arguments: [("127.0.0.1", loopbackV4), ("::1", loopbackV6), ("[::1]", loopbackV6)])
    func ipLiteralMatchesIPSAN(host: String, address: [UInt8]) async throws {
        let root = try TestPKI.certificateAuthority()
        let leaf = try TestPKI.issued(commonName: "loopback", by: root, ipSANs: [address])
        #expect(try await Self.verdict(leaf: leaf, root: root, host: host) == .accepted)
    }

    @Test("an IP-literal host the leaf does not name is rejected")
    func ipLiteralMismatchRejected() async throws {
        let root = try TestPKI.certificateAuthority()
        let leaf = try TestPKI.issued(
            commonName: "other",
            by: root,
            sans: ["127.0.0.1"],
            ipSANs: [[127, 0, 0, 2]]
        )
        #expect(try await Self.verdict(leaf: leaf, root: root, host: "127.0.0.1") != .accepted)
    }

    @Test("a server certificate restricted to client authentication is rejected")
    func clientOnlyLeafRejected() async throws {
        let root = try TestPKI.certificateAuthority()
        let leaf = try TestPKI.issued(
            commonName: "server.test",
            by: root,
            sans: ["server.test"],
            usages: [.clientAuth]
        )
        #expect(try await Self.verdict(leaf: leaf, root: root, host: "server.test") != .accepted)
    }

    @Test(
        "server authentication, any usage, or no restriction at all is accepted",
        arguments: [[ExtendedKeyUsage.Usage.serverAuth], [.any], [.clientAuth, .serverAuth]])
    func allowingLeafAccepted(usages: [ExtendedKeyUsage.Usage]) async throws {
        let root = try TestPKI.certificateAuthority()
        let leaf = try TestPKI.issued(
            commonName: "server.test",
            by: root,
            sans: ["server.test"],
            usages: usages
        )
        #expect(try await Self.verdict(leaf: leaf, root: root, host: "server.test") == .accepted)
        let plain = try TestPKI.issued(commonName: "plain", by: root, sans: ["server.test"])
        #expect(try await Self.verdict(leaf: plain, root: root, host: "server.test") == .accepted)
    }

    @Test("an intermediate restricted to client authentication cannot vouch for a server")
    func clientOnlyIntermediateRejected() async throws {
        let root = try TestPKI.certificateAuthority()
        let intermediate = try TestPKI.issued(
            commonName: "Client CA",
            by: root,
            isAuthority: true,
            usages: [.clientAuth]
        )
        let leaf = try TestPKI.issued(
            commonName: "server.test",
            by: intermediate,
            sans: ["server.test"]
        )
        let verdict = try await Self.verdict(
            leaf: leaf,
            root: root,
            host: "server.test",
            intermediate: intermediate
        )
        #expect(verdict != .accepted)
    }

    @Test("a critical extended key usage that allows server authentication is understood")
    func criticalServerUsageAccepted() async throws {
        let root = try TestPKI.certificateAuthority()
        let leaf = try TestPKI.issued(
            commonName: "server.test",
            by: root,
            sans: ["server.test"],
            usages: [.serverAuth],
            usagesCritical: true
        )
        #expect(try await Self.verdict(leaf: leaf, root: root, host: "server.test") == .accepted)
    }

    @Test("without a required purpose the validator checks no usage, as for client certificates")
    func noPurposeChecksNoUsage() async throws {
        let root = try TestPKI.certificateAuthority()
        let leaf = try TestPKI.issued(
            commonName: "server.test",
            by: root,
            sans: ["server.test"],
            usages: [.clientAuth]
        )
        let verdict = try await Self.verdict(
            leaf: leaf,
            root: root,
            host: "server.test",
            purpose: nil
        )
        #expect(verdict == .accepted)
    }
}
