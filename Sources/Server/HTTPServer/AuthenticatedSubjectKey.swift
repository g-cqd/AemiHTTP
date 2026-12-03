//
//  AuthenticatedSubjectKey.swift
//  HTTPServer
//
//  Strongly-typed ``RequestStorageKey`` for the authenticated principal populated by auth
//  middlewares (Basic, JWT, ForwardAuth) alongside the `X-Auth-Subject` header assertion.
//

/// Typed ``RequestContext`` key carrying the verified authentication subject (e.g. JWT `sub` or
/// Basic username), eliminating stringly-typed header lookups inside handlers.
public enum AuthenticatedSubjectKey: RequestStorageKey {
    /// Verified subject identifier.
    public typealias Value = String
}
