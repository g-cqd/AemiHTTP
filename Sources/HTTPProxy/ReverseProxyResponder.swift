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

internal import AemiKernel
public import HTTPClient
public import HTTPConcurrency
public import HTTPCore
public import HTTPServer
public import HTTPTransport
internal import Synchronization

/// Forwards incoming `HTTPServer` requests to one or more upstream HTTP/HTTPS backends.
public struct ReverseProxyResponder: HTTPResponder {
    /// How incoming `Host` headers are forwarded to the upstream.
    public enum HostPolicy: Sendable, Equatable {
        /// Rewrite `Host` to the selected upstream's authority (safe default for virtual hosts).
        case rewriteToUpstream
        /// Preserve the client's original `Host` header.
        case preserveIncoming
        /// Stamp an explicit `Host` header value regardless of the incoming or upstream host.
        case fixed(String)
    }

    let pool: UpstreamPoolState
    let balancing: LoadBalancerPolicy
    let client: HTTPClient
    private let hostPolicy: HostPolicy
    private let stripPathPrefix: String?
    let proxyPseudonym: String
    private let trustedProxies: IPPrefixSet
    let dialRetryDuration: Duration
    private let taskProvider: any TaskProvider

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
        outlierEjectionDuration: Duration = .seconds(15),
        resolveOverrides: [String: String] = [:],
        dialRetryDuration: Duration = .zero,
        taskProvider: any TaskProvider = LiveTaskProvider()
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
            config.resolveOverrides = resolveOverrides
            self.client = HTTPClient(configuration: config, taskProvider: taskProvider)
        }
        self.hostPolicy = hostPolicy
        self.stripPathPrefix = stripPathPrefix
        self.proxyPseudonym = proxyPseudonym
        self.trustedProxies = trustedProxies
        self.dialRetryDuration = dialRetryDuration
        self.taskProvider = taskProvider
    }

    /// Convenience initializer for a single upstream backend.
    public init(
        upstream: ProxyUpstream,
        client: HTTPClient? = nil,
        hostPolicy: HostPolicy = .rewriteToUpstream,
        stripPathPrefix: String? = nil,
        proxyPseudonym: String = "aemi-proxy",
        trustedProxies: IPPrefixSet = .none,
        taskProvider: any TaskProvider = LiveTaskProvider()
    ) {
        self.init(
            upstreams: [upstream],
            client: client,
            balancing: .roundRobin,
            hostPolicy: hostPolicy,
            stripPathPrefix: stripPathPrefix,
            proxyPseudonym: proxyPseudonym,
            trustedProxies: trustedProxies,
            taskProvider: taskProvider
        )
    }

    /// Atomically swaps the upstream pool at runtime without restarting listeners (reactive updates).
    public func updateUpstreams(_ upstreams: [ProxyUpstream]) {
        pool.replace(with: upstreams)
    }

    /// Returns a live diagnostic snapshot of every configured upstream backend.
    public func upstreamSnapshots() -> [UpstreamHealthSnapshot] {
        pool.snapshots()
    }

    /// Consumes a dynamic upstream-discovery stream (DNS SRV, Kubernetes Endpoints, or future SWIM
    /// cluster membership), atomically swapping the upstream pool on each emitted update until the
    /// stream ends or the task is cancelled.
    public func runDiscovery<S: AsyncSequence>(
        _ stream: S
    ) async where S.Element == [ProxyUpstream] {
        do {
            for try await upstreams in stream {
                if Task.isCancelled {
                    break
                }
                pool.replace(with: upstreams)
            }
        }
        catch {
            // Keep the last known-good upstream set intact if discovery errors out.
        }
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
        let deadline = ContinuousClock.now + dialRetryDuration
        var backoff: Duration = .milliseconds(25)
        let canRetryReset = request.method.isIdempotent && !Self.hasRequestBody(request)

        while true {
            guard let upstream = pool.acquire(policy: balancing) else {
                return proxyError(.badGateway, reason: "destination_unavailable")
            }

            let outbound = buildOutboundRequest(from: request, upstream: upstream, context: context)
            let outboundBody = makeOutboundBody(from: body, request: request)

            let releaseOnce = makeReleaseOnce(for: upstream)
            do {
                return try await forwardStreaming(
                    outbound,
                    body: outboundBody,
                    releaseOnce: releaseOnce
                )
            }
            catch {
                releaseOnce(true)
                let now = ContinuousClock.now
                let retryable = Self.isRetryableDialError(error, allowReset: canRetryReset)
                guard dialRetryDuration > .zero, retryable, !Task.isCancelled, now < deadline else {
                    return proxyError(.badGateway, reason: "connection_refused")
                }
                let remaining = deadline - now
                let delay = min(backoff, remaining)
                try? await Task.sleep(for: delay)
                guard !Task.isCancelled else {
                    return proxyError(.badGateway, reason: "connection_refused")
                }
                backoff = min(backoff * 2, .milliseconds(200))
            }
        }
    }

    private static func hasRequestBody(_ request: HTTPRequest) -> Bool {
        if let len = request.headerFields[.contentLength], let n = Int(len), n > 0 {
            return true
        }
        return request.headerFields[.transferEncoding] != nil
    }

    /// Returns an idempotent closure that releases `upstream` back to `pool` at most once.
    func makeReleaseOnce(for upstream: ProxyUpstream) -> @Sendable (Bool) -> Void {
        let released = Atomic<Bool>(false)
        let poolRef = pool
        return { failed in
            if released.compareExchange(
                expected: false,
                desired: true,
                ordering: .acquiringAndReleasing
            )
            .exchanged {
                poolRef.release(upstream, failed: failed)
            }
        }
    }

    static func isRetryableDialError(_ error: any Error, allowReset: Bool) -> Bool {
        guard let clientError = error as? HTTPClientError else {
            return false
        }
        switch clientError {
            case .connectFailed:
                return true
            case .connectionClosed:
                return allowReset
            default:
                return false
        }
    }

    /// Builds an error response stamped with RFC 9209 `Proxy-Status`.
    func proxyError(_ status: HTTPStatus, reason: String) -> ServerResponse {
        var fields = HTTPFields()
        if let proxyStatus = HTTPFieldName("proxy-status") {
            _ = fields.setValue("\(proxyPseudonym); error=\(reason)", for: proxyStatus)
        }
        return ServerResponse(HTTPResponse(status: status, headerFields: fields))
    }

    func hasForwardingLoop(_ fields: HTTPFields) -> Bool {
        for value in fields.values(for: .via) where value.contains(proxyPseudonym) {
            return true
        }
        return false
    }

    func buildOutboundRequest(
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
                forwarded += ";host=\"\(Self.escapeRFC7239QuotedString(incomingHost))\""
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
        switch hostPolicy {
            case .rewriteToUpstream:
                break
            case .preserveIncoming:
                if let incomingHost = request.effectiveAuthority {
                    _ = fields.setValue(incomingHost, for: .host)
                }
            case .fixed(let host):
                _ = fields.setValue(host, for: .host)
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

    /// Escapes `\` and `"` and strips control bytes inside an RFC 7239 quoted-string parameter so
    /// a programmatically constructed authority can never inject extra `Forwarded` parameters.
    private static func escapeRFC7239QuotedString(_ value: String) -> String {
        var out = ""
        out.reserveCapacity(value.utf8.count)
        for scalar in value.unicodeScalars {
            let v = scalar.value
            if v < 0x20 || v == 0x7F {
                continue
            }
            if scalar == "\\" || scalar == "\"" {
                out.append("\\")
            }
            out.unicodeScalars.append(scalar)
        }
        return out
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
                let provider = taskProvider
                let asyncStream = AsyncThrowingStream<[UInt8], any Error> { continuation in
                    let task = provider.task {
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

    /// Streams upstream response headers immediately and pipes body chunks incrementally into
    /// `ResponseStream` with bounded byte-watermarked backpressure (256 KiB high / 64 KiB low)
    /// so neither SSE nor large downloads buffer unbounded memory.
    private func forwardStreaming(
        _ request: HTTPRequest,
        body: HTTPClientBody,
        releaseOnce: @escaping @Sendable (Bool) -> Void
    ) async throws -> ServerResponse {
        let clientRef = client
        let pseudonym = proxyPseudonym
        let pipe = ProxyStreamPipe(highWatermark: 256 * 1_024, lowWatermark: 64 * 1_024)
        let headGate = Lock<
            (
                waiter: CheckedContinuation<HTTPResponse, any Error>?,
                result: Result<HTTPResponse, any Error>?
            )
        >((nil, nil))

        let settleHead: @Sendable (Result<HTTPResponse, any Error>) -> Void = { outcome in
            let waiter = headGate.withLock {
                state -> CheckedContinuation<HTTPResponse, any Error>? in
                guard state.result == nil else {
                    return nil
                }
                state.result = outcome
                let cont = state.waiter
                state.waiter = nil
                return cont
            }
            waiter?.resume(with: outcome)
        }

        let pumpTask = taskProvider.task {
            do {
                try await clientRef.withResponse(request, body: body) { response in
                    var responseFields = HopByHopHeaders.stripping(from: response.headerFields)
                    _ = responseFields.append("1.1 \(pseudonym)", for: .via)
                    let head = HTTPResponse(status: response.status, headerFields: responseFields)
                    settleHead(.success(head))

                    while let chunk = try await response.next() {
                        if !chunk.isEmpty {
                            let accepted = await pipe.send(chunk)
                            if !accepted { break }
                        }
                    }
                    pipe.finish(error: nil)
                    let isServerError = head.status.code >= 502 && head.status.code <= 504
                    releaseOnce(isServerError)
                }
            }
            catch {
                settleHead(.failure(error))
                pipe.finish(error: error)
                releaseOnce(true)
            }
        }

        let head: HTTPResponse = try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { cont in
                let existing = headGate.withLock { state -> Result<HTTPResponse, any Error>? in
                    if let res = state.result {
                        return res
                    }
                    if Task.isCancelled {
                        return .failure(CancellationError())
                    }
                    state.waiter = cont
                    return nil
                }
                if let existing { cont.resume(with: existing) }
            }
        } onCancel: {
            pumpTask.cancel()
            pipe.abandon()
            settleHead(.failure(CancellationError()))
        }

        let contentLength = head.headerFields[.contentLength].flatMap(Int.init)
        let responseStream = ResponseStream(contentLength: contentLength) { writer in
            defer {
                pipe.abandon()
                pumpTask.cancel()
                releaseOnce(false)
            }
            while let chunk = try await pipe.next() {
                try await writer.write(chunk)
            }
        }
        return ServerResponse(head, stream: responseStream)
    }
}
