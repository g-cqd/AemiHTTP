//
//  TLSIdentityCatalog.swift
//  HTTPTLS
//
//  The standard ``TLSIdentitySelector``: a default identity plus a per-server-name map —
//  matching DNS host names case-insensitively in ASCII (RFC 6066 §3, RFC 4343) so a client
//  sending a case variant such as `ALPHA.TEST` cannot bypass per-host identity selection and
//  fall back to the default identity (CVE-2026-53622 / CWE-288). An unmatched name, or a
//  client that sends no SNI, gets the default.
//

/// A default identity plus SNI-selected per-name identities (RFC 6066 §3).
public struct TLSIdentityCatalog: TLSIdentitySelector {
    /// The identity served when no SNI name matches (or none was sent).
    public var defaultIdentity: any TLSIdentityProvider
    /// Per-server-name identities, keyed by ASCII-lowercased `server_name` host.
    public var sniIdentities: [String: any TLSIdentityProvider] {
        didSet { normalizedIdentities = Self.normalize(sniIdentities) }
    }
    private var normalizedIdentities: [String: any TLSIdentityProvider]

    /// Creates a catalog (single-identity when `sniIdentities` stays empty).
    public init(
        defaultIdentity: any TLSIdentityProvider,
        sniIdentities: [String: any TLSIdentityProvider] = [:]
    ) {
        self.defaultIdentity = defaultIdentity
        self.sniIdentities = sniIdentities
        self.normalizedIdentities = Self.normalize(sniIdentities)
    }

    /// ASCII case-insensitive match on the offered host (RFC 4343), else the default.
    public func identity(forServerName name: String?) -> any TLSIdentityProvider {
        guard let name, let matched = normalizedIdentities[Self.asciiLowercased(name)] else {
            return defaultIdentity
        }
        return matched
    }

    private static func normalize(
        _ identities: [String: any TLSIdentityProvider]
    ) -> [String: any TLSIdentityProvider] {
        var result: [String: any TLSIdentityProvider] = [:]
        result.reserveCapacity(identities.count)
        for (name, identity) in identities {
            result[asciiLowercased(name)] = identity
        }
        return result
    }

    private static func asciiLowercased(_ value: String) -> String {
        var scalars = String.UnicodeScalarView()
        scalars.reserveCapacity(value.unicodeScalars.count)
        for scalar in value.unicodeScalars {
            if scalar.value >= 0x41, scalar.value <= 0x5A,
                let lowered = UnicodeScalar(scalar.value + 0x20)
            {
                scalars.append(lowered)
            }
            else {
                scalars.append(scalar)
            }
        }
        return String(scalars)
    }
}
