//
//  HTTPEndpointPolicy.swift
//  HTTPCore
//
//  Transport policy governing where HTTP credentials may travel (HTTPS anywhere; plain HTTP only to
//  loopback when carrying credentials). Foundation-free.
//

/// Transport policy governing where HTTP credentials may travel.
public enum HTTPEndpointPolicy {
    private static let loopbackHosts: Set<String> = ["localhost", "127.0.0.1", "::1", "[::1]"]

    /// Returns a human-readable refusal reason (never repeating the URL or host) when an endpoint is
    /// unsafe for `carriesCredential`, or `nil` when allowed.
    public static func refusal(scheme: String?, host: String?, carriesCredential: Bool) -> String? {
        guard let rawScheme = scheme, let rawHost = host, !rawHost.isEmpty else {
            return "it is not a URL"
        }
        let normalizedScheme = rawScheme.lowercased()
        let normalizedHost = rawHost.lowercased()
        switch normalizedScheme {
            case "https":
                return nil
            case "http" where !carriesCredential || loopbackHosts.contains(normalizedHost):
                return nil
            case "http":
                return
                    "plain http to another machine would send the credential unencrypted; use https, or http only for localhost"
            default:
                return "it is not an http or https URL"
        }
    }
}
