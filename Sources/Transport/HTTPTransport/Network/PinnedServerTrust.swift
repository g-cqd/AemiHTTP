//
//  PinnedServerTrust.swift
//  HTTPTransport
//
//  A client's server-trust decision when its trust is pinned to explicit roots (ADR 0012): SecTrust's
//  SSL server policy for the server name (host name, validity, extended key usage), anchored on those
//  roots only. Shared by the TLS-over-TCP verify block and the QUIC certificate validator.
//

#if canImport(Security)

    internal import Foundation
    internal import Security

    // SAFETY: `SecCertificate` is an immutable Core Foundation object, safe to share across threads;
    // `anchors`, `serverName`, and `decoded` are immutable `let` properties.
    /// Evaluates a server's chain against pinned roots for one server name, failing closed.
    struct PinnedServerTrust: @unchecked Sendable {
        private let anchors: [SecCertificate]
        private let serverName: String
        private let decoded: Bool

        init(serverName: String, rootsDER: [[UInt8]]) {
            anchors = rootsDER.compactMap { SecCertificateCreateWithData(nil, Data($0) as CFData) }
            decoded = anchors.count == rootsDER.count && !anchors.isEmpty
            self.serverName = serverName
        }

        /// Whether the chain in `trust` validates for the server name to one of the pinned roots.
        func accepts(_ trust: sec_trust_t) -> Bool {
            let evaluation = unsafe sec_trust_copy_ref(trust).takeRetainedValue()
            let policy = SecPolicyCreateSSL(true, serverName as CFString)
            guard decoded,
                SecTrustSetPolicies(evaluation, policy) == errSecSuccess,
                SecTrustSetAnchorCertificates(evaluation, anchors as CFArray) == errSecSuccess,
                SecTrustSetAnchorCertificatesOnly(evaluation, true) == errSecSuccess
            else {
                return false
            }
            return SecTrustEvaluateWithError(evaluation, nil)
        }
    }

#endif
