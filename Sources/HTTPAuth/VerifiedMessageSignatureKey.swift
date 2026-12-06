public import HTTPServer

/// Context storage key exposing the verified RFC 9421 signature metadata to downstream handlers.
public enum VerifiedMessageSignatureKey: RequestStorageKey {
    /// The verified RFC 9421 signature record.
    public typealias Value = HTTPMessageSignature.Verified
}
