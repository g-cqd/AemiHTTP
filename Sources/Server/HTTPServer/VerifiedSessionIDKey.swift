//
//  VerifiedSessionIDKey.swift
//  HTTPServer
//
//  Strongly-typed ``RequestStorageKey`` for the verified session identifier populated by
//  ``SessionMiddleware`` alongside `X-Session-ID`.
//

/// Typed ``RequestContext`` key carrying the verified session identifier.
public enum VerifiedSessionIDKey: RequestStorageKey {
    /// Verified session identifier.
    public typealias Value = String
}
