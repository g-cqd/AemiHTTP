//
//  IPFilterMiddleware.swift
//  HTTPServer
//
//  Allows or denies requests by client IP prefix (``IPPrefixSet``), resolving the client address
//  through verified `Forwarded` / `X-Forwarded-For` hops only when the direct transport peer sits
//  inside `trustingProxies`.
//

public import HTTPCore
public import HTTPTransport

/// Filters requests by client IP address against an allow-list or deny-list of CIDR prefixes.
public struct IPFilterMiddleware: HTTPMiddleware {
    /// Whether matching prefixes are permitted or rejected.
    public enum Mode: Sendable {
        /// Only clients inside the set are allowed; everyone else receives `403 Forbidden`.
        case allowOnly(IPPrefixSet)
        /// Clients inside the set receive `403 Forbidden`; everyone else proceeds.
        case deny(IPPrefixSet)
    }

    private let mode: Mode
    private let trustedProxies: IPPrefixSet

    /// Creates an IP filter.
    public init(mode: Mode, trustingProxies: IPPrefixSet = .none) {
        self.mode = mode
        self.trustedProxies = trustingProxies
    }

    /// Admits or rejects the request based on the verified client IP address.
    public func respond(
        to request: HTTPRequest,
        body: RequestBody,
        context: RequestContext,
        next: any HTTPResponder
    ) async -> ServerResponse {
        guard let peer = context.connection.peer?.ipAddress else {
            // Without a peer IP: allow-list fails closed, deny-list allows.
            if case .allowOnly = mode {
                return ServerResponse(HTTPResponse(status: .forbidden))
            }
            return await next.respond(to: request, body: body, context: context)
        }
        let client =
            ForwardedAddress.client(
                request.headerFields, peer: peer, trusting: trustedProxies
            ) ?? peer
        switch mode {
            case .allowOnly(let allowed):
                guard allowed.contains(client) else {
                    return ServerResponse(HTTPResponse(status: .forbidden))
                }
            case .deny(let blocked):
                if blocked.contains(client) {
                    return ServerResponse(HTTPResponse(status: .forbidden))
                }
        }
        return await next.respond(to: request, body: body, context: context)
    }
}
