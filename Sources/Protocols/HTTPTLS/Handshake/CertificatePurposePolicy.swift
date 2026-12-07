//
//  CertificatePurposePolicy.swift
//  HTTPTLS
//
//  RFC 5280 §4.2.1.12: a certificate that lists extended key usages may be used only for those
//  (or for any, with `anyExtendedKeyUsage`). swift-certificates parses the extension but enforces
//  nothing, so a server certificate restricted to client authentication was accepted, and a
//  critical extended key usage failed every chain as an unhandled critical extension.
//

internal import SwiftASN1
internal import X509

/// Every certificate below the anchor that restricts its usage must allow `purpose`.
///
/// Intermediates are checked too, as browsers do: a CA restricted to client certificates cannot
/// vouch for a server. The anchor is trusted as configured.
struct CertificatePurposePolicy: VerifierPolicy {
    private let usage: ExtendedKeyUsage.Usage

    init(_ purpose: TLSCertificatePurpose) {
        switch purpose {
            case .serverAuthentication:
                usage = .serverAuth
            case .clientAuthentication:
                usage = .clientAuth
        }
    }

    var verifyingCriticalExtensions: [ASN1ObjectIdentifier] {
        [.X509ExtensionID.extendedKeyUsage]
    }

    mutating func chainMeetsPolicyRequirements(
        chain: UnverifiedCertificateChain
    ) -> PolicyEvaluationResult {
        for certificate in chain.dropLast() {
            let usages: ExtendedKeyUsage?
            do {
                usages = try certificate.extensions.extendedKeyUsage
            }
            catch {
                let reason = "undecodable extended key usage: \(error)"
                return .failsToMeetPolicy(.init(reason))
            }
            guard let usages, !usages.contains(usage), !usages.contains(.any) else {
                continue
            }
            let reason = "\(certificate.subject) does not allow \(usage) (RFC 5280 §4.2.1.12)"
            return .failsToMeetPolicy(.init(reason))
        }
        return .meetsPolicy
    }
}
