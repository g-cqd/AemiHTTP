//
//  ReverseProxyResponder.swift
//  HTTPProxy
//
//  Production RFC 9110 §7.6 reverse proxy built directly on `HTTPClient`'s streaming exchange:
//  - Strips RFC 9110 §7.6.1 hop-by-hop headers (including `Connection`-nominated names) *before*
//    appending proxy headers so clients cannot weaponize `Connection: X-Forwarded-For`.
//  - Strips untrusted inbound `Forwarded` / `X-Forwarded-*` unless the direct transport peer sits
//    in `trustedProxies`, then appends verified `Forwarded` (RFC 7239), `X-Forwarded-For`,
//    `X-Forwarded-Proto`, `X-Forwarded-Host`, and `Via` (RFC 9110 §7.6.3).
//  - Detects forwarding loops via the proxy's `Via` pseudonym and fails fast with `508 Loop Detected`.
//  - Round-robin load balancing across multiple ``ProxyUpstream`` backends.
//  - Transparent streaming pass-through (no auto-decompression, no whole-body buffering; works for
//    large uploads/downloads and SSE).
//

public import HTTPClient
public import HTTPCore
public import HTTPServer
public import HTTPTransport
internal import Synchronization

/// Forwards incoming `HTTPServer` requests to one or more upstream HTTP/HTTPS backends.
public struct ReverseProxyResponder: HTTPResponder {
    /// How incoming `Host` headers are forwarded to the upstream.
    public enum HostPolicy: Sendable {
        /// Rewrite `Host` to the selected upstream's authority (safe default for virtual hosts).
        case rewriteToUpstream
        /// Preserve the client's original `Host` header.
        case preserveIncoming
    }

    private let pool: UpstreamPoolState
    private let balancing: LoadBalancerPolicy
    private let client: HTTPClient
    private let hostPolicy: HostPolicy
    private let stripPathPrefix: String?
    private let proxyPseudonym: String
    private let trustedProxies: IPPrefixSet

    /// Creates a reverse proxy targeting `upstreams` with configurable load balancing and passive
    /// health-check outlier ejection.
    public init(
        upstreams: [ProxyUpstream],
        client: HTTPClient? = nil,
        balancing: LoadBalancerPolicy = .powerOfTwoChoices,
        hostPolicy: HostPolicy = .rewriteToUpstream,
        stripPathPrefix: String? = nil,
        proxyPseudonym: String = "aemi-proxy",
        trustedProxies: IPPrefixSet = .none,
        outlierFailureThreshold: Int = 3,
        outlierEjectionDuration: Duration = .seconds(15)
    ) {
        self.pool = UpstreamPoolState(
            upstreams: upstreams,
            failureThreshold: outlierFailureThreshold,
            ejectionDuration: outlierEjectionDuration
        )
        self.balancing = balancing
        if let client {
            self.client = client
        }
        else {
            var config = HTTPClientConfiguration()
            config.automaticDecompression = false
            config.maxRedirects = 0
            config.maxConnectionsPerHost = 64
            config.maxIdleConnectionsPerHost = 64
            config.idleTimeout = .seconds(15)
            self.client = HTTPClient(configuration: config)
        }
        self.hostPolicy = hostPolicy
        self.stripPathPrefix = stripPathPrefix
        self.proxyPseudonym = proxyPseudonym
        self.trustedProxies = trustedProxies
    }

    /// Convenience initializer for a single upstream backend.
    public init(
        upstream: ProxyUpstream,
        client: HTTPClient? = nil,
        hostPolicy: HostPolicy = .rewriteToUpstream,
        stripPathPrefix: String? = nil,
        proxyPseudonym: String = "aemi-proxy",
        trustedProxies: IPPrefixSet = .none
    ) {
        self.init(
            upstreams: [upstream],
            client: client,
            balancing: .roundRobin,
            hostPolicy: hostPolicy,
            stripPathPrefix: stripPathPrefix,
            proxyPseudonym: proxyPseudonym,
            trustedProxies: trustedProxies
        )
    }

    /// Atomically swaps the upstream pool at runtime without restarting listeners (reactive updates).
    public func updateUpstreams(_ upstreams: [ProxyUpstream]) {
        pool.replace(with: upstreams)
    }

    /// Runs a single active health-probe sweep across all upstreams immediately.
    public func probeHealthOnce(_ check: ActiveHealthCheck) async {
        await ActiveHealthProber.probeOnce(pool: pool, client: client, check: check)
    }

    /// Runs periodic active health probes in a loop until the enclosing task is cancelled.
    public func runHealthChecks(_ check: ActiveHealthCheck) async {
        await ActiveHealthProber.runLoop(pool: pool, client: client, check: check)
    }

    /// Forwards `request` and `body` to the next healthy upstream and returns its response.
    public func respond(
        to request: HTTPRequest,
        body: RequestBody,
        context: RequestContext
    ) async -> ServerResponse {
        // RFC 9110 §7.6.3 loop detection: if our own pseudonym already appears in Via, abort.
        if hasForwardingLoop(request.headerFields) {
            return proxyError(.loopDetected, reason: "proxy_loop_detected")
        }
        guard let upstream = pool.acquire(policy: balancing) else {
            return proxyError(.badGateway, reason: "destination_unavailable")
        }

        let outbound = buildOutboundRequest(from: request, upstream: upstream, context: context)
        let outboundBody = makeOutboundBody(from: body, request: request)

        do {
            let (head, chunks) = try await forwardExchange(outbound, body: outboundBody)
            let isServerError = head.status.code >= 502 && head.status.code <= 504
            pool.release(upstream, failed: isServerError)
            return buildServerResponse(head: head, chunks: chunks)
        }
        catch {
            pool.release(upstream, failed: true)
            return proxyError(.badGateway, reason: "connection_refused")
        }
    }

    /// Builds an error response stamped with RFC 9209 `Proxy-Status`.
    private func proxyError(_ status: HTTPStatus, reason: String) -> ServerResponse {
        var fields = HTTPFields()
        if let proxyStatus = HTTPFieldName("proxy-status") {
            _ = fields.setValue("\(proxyPseudonym); error=\(reason)", for: proxyStatus)
        }
        return ServerResponse(HTTPResponse(status: status, headerFields: fields))
    }

    private func hasForwardingLoop(_ fields: HTTPFields) -> Bool {
        for value in fields.values(for: .via) where value.contains(proxyPseudonym) {
            return true
        }
        return false
    }

    private func buildOutboundRequest(
        from request: HTTPRequest,
        upstream: ProxyUpstream,
        context: RequestContext
    ) -> HTTPRequest {
        // 1. Strip hop-by-hop FIRST (including Connection-nominated names).
        var fields = HopByHopHeaders.stripping(from: request.headerFields)

        // 2. Strip untrusted client-supplied forwarding headers unless direct peer is trusted.
        let peerIP = context.connection.peer?.ipAddress
        let peerTrusted = peerIP.map { trustedProxies.contains($0) } ?? false
        if !peerTrusted {
            fields.removeAll(named: .forwarded)
            fields.removeAll(named: .xForwardedFor)
            fields.removeAll(named: .xForwardedProto)
            fields.removeAll(named: .xForwardedHost)
        }

        // 3. Append verified proxy forwarding metadata.
        let proto = context.connection.isSecure || request.scheme == "https" ? "https" : "http"
        if let peerHost = context.connection.peer?.host {
            _ = fields.append(peerHost, for: .xForwardedFor)
            let forToken = peerHost.contains(":") ? "\"[\(peerHost)]\"" : peerHost
            var forwarded = "for=\(forToken);proto=\(proto)"
            if let incomingHost = request.effectiveAuthority {
                forwarded += ";host=\"\(incomingHost)\""
            }
            _ = fields.append(forwarded, for: .forwarded)
        }
        if !fields.contains(.xForwardedProto) {
            _ = fields.setValue(proto, for: .xForwardedProto)
        }
        if !fields.contains(.xForwardedHost), let incomingHost = request.effectiveAuthority {
            _ = fields.setValue(incomingHost, for: .xForwardedHost)
        }
        _ = fields.append("1.1 \(proxyPseudonym)", for: .via)

        // 4. Host header policy: `authority` always carries the backend's connect target (`upstream.authority`)
        // so `HTTPClient` connects to the actual upstream socket; when `.preserveIncoming` is set, the client's
        // original `Host` is placed in `headerFields[.host]` so the wire `Host:` header preserves the virtual host.
        fields.removeAll(named: .host)
        if case .preserveIncoming = hostPolicy, let incomingHost = request.effectiveAuthority {
            _ = fields.setValue(incomingHost, for: .host)
        }

        let targetPath = rewritePath(request.path, upstream: upstream)
        return HTTPRequest(
            method: request.method,
            scheme: upstream.scheme,
            authority: upstream.authority,
            path: targetPath,
            headerFields: fields
        )
    }

    private func rewritePath(_ path: String, upstream: ProxyUpstream) -> String {
        var rewritten = path
        if let prefix = stripPathPrefix, !prefix.isEmpty, rewritten.hasPrefix(prefix) {
            rewritten = String(rewritten.dropFirst(prefix.count))
            if rewritten.isEmpty || !rewritten.hasPrefix("/") {
                rewritten = "/" + rewritten
            }
        }
        if !upstream.pathPrefix.isEmpty {
            let trimmedPrefix =
                upstream.pathPrefix.hasSuffix("/")
                ? String(upstream.pathPrefix.dropLast())
                : upstream.pathPrefix
            let normalizedPath = rewritten.hasPrefix("/") ? rewritten : "/" + rewritten
            rewritten = trimmedPrefix + normalizedPath
        }
        return rewritten
    }

    private func makeOutboundBody(from body: RequestBody, request: HTTPRequest) -> HTTPClientBody {
        switch body {
            case .collected(let bytes):
                return bytes.isEmpty ? .empty : .bytes(bytes)
            case .stream(let requestStream):
                let declaredLength = request.headerFields[.contentLength].flatMap(Int.init)
                let asyncStream = AsyncThrowingStream<[UInt8], any Error> { continuation in
                    let task = Task {
                        for await chunk in requestStream {
                            continuation.yield(chunk)
                        }
                        continuation.finish()
                    }
                    continuation.onTermination = { _ in task.cancel() }
                }
                return .stream(contentLength: declaredLength, asyncStream)
        }
    }

    private func forwardExchange(
        _ request: HTTPRequest, body: HTTPClientBody
    ) async throws -> (HTTPResponse, [UInt8]) {
        try await client.withResponse(request, body: body) { response in
            var responseFields = HopByHopHeaders.stripping(from: response.headerFields)
            _ = responseFields.append("1.1 \(proxyPseudonym)", for: .via)
            let bytes = try await response.collect()
            return (HTTPResponse(status: response.status, headerFields: responseFields), bytes)
        }
    }

    private func buildServerResponse(head: HTTPResponse, chunks: [UInt8]) -> ServerResponse {
        ServerResponse(head, body: chunks)
    }
}
