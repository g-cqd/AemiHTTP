//
//  HTTPClient.swift
//  HTTPClient
//
//  The outbound HTTP/1.1 + HTTP/2 + HTTP/3 client: pooled connections over POSIX transport
//  backbones (kqueue / epoll) + QUIC with the in-house TLS 1.3 client, RFC 9112/9113/9114 framing,
//  RFC 9110 content decoding (zstd, gzip, deflate), deadlines, one retry of idempotent requests on
//  stale keep-alive connections, and policy-filtered redirects.
//

internal import HTTP1
public import HTTPConcurrency
public import HTTPCore

/// An outbound HTTP/1.1 client with per-origin keep-alive pooling.
public final class HTTPClient: Sendable {
    /// The client's outbound policy.
    public let configuration: HTTPClientConfiguration
    let pool: HTTPConnectionPool
    let limits: HTTPLimits

    deinit {
        // Pooled connections close when the pool actor is released; call ``shutdown()`` to close
        // them deterministically.
    }

    /// Creates a client; connections are opened lazily per origin.
    public init(
        configuration: HTTPClientConfiguration = HTTPClientConfiguration(),
        taskProvider: any TaskProvider = LiveTaskProvider()
    ) {
        self.configuration = configuration
        let bodyBound = max(1, configuration.maxResponseBodyBytes)
        let builtLimits = HTTPLimits.default.with { draft in
            draft.maxBodySize = bodyBound
            draft.maxDecompressedBodySize = bodyBound
        }
        self.limits = builtLimits
        self.pool = HTTPConnectionPool(
            configuration: configuration,
            limits: builtLimits,
            taskProvider: taskProvider,
            router: ProxyRouter(policy: configuration.proxy)
        )
    }

    /// Fetches `url` (`http` / `https`, absolute) with `headers`.
    public func get(
        _ url: String,
        headers: HTTPFields = HTTPFields()
    ) async throws(HTTPClientError) -> HTTPClientResponse {
        let target = try HTTPClientURL(url)
        return try await execute(
            HTTPRequest(
                method: .get,
                scheme: target.scheme,
                authority: target.authority,
                path: target.path,
                headerFields: headers
            )
        )
    }

    /// Performs `request` (absolute-form: `scheme` + `authority` + origin-form `path`) with `body`,
    /// following redirects and decoding the response's content codings.
    public func execute(
        _ request: HTTPRequest,
        body: [UInt8] = []
    ) async throws(HTTPClientError) -> HTTPClientResponse {
        if configuration.middleware.isEmpty {
            return try await executeCore(request, body: body)
        }
        return try await runMiddleware(index: 0, request: request, body: body)
    }

    /// Streams an upload (`body`) and hands the incremental ``HTTPClientStreamingResponse`` to
    /// `handler` while holding the pooled connection lease.
    ///
    /// Does not follow redirects or auto-decompress (ideal for large file transfers, SSE, and
    /// transparent reverse-proxy pass-through). If `handler` returns early without draining the
    /// body to EOF, the connection is closed rather than returned to the pool.
    public func withResponse<T: Sendable>(
        _ request: HTTPRequest,
        body: HTTPClientBody = .empty,
        _ handler: @Sendable (HTTPClientStreamingResponse) async throws -> T
    ) async throws -> T {
        let origin = try HTTPOrigin(
            scheme: request.scheme,
            authority: request.authority ?? request.effectiveAuthority
        )
        let (headBytes, expectContinue) = try serializeStreamingHead(
            try await proxied(request, origin: origin),
            body: body,
            origin: origin
        )
        let canRetryStale: Bool =
            switch body {
                case .empty, .bytes:
                    request.method.isIdempotent
                case .stream:
                    false
            }
        var attempt = 0
        while true {
            attempt += 1
            let acquired = try await withDeadline(configuration.connectTimeout) {
                try await self.pool.acquire(origin)
            }
            do {
                return try await dispatchStreaming(
                    acquired: acquired,
                    request: request,
                    origin: origin,
                    headBytes: headBytes,
                    body: body,
                    expectContinue: expectContinue,
                    handler: handler
                )
            }
            catch {
                let stale = (error as? HTTPClientError) == .connectionClosed
                if stale, !acquired.isFresh, canRetryStale, attempt == 1 {
                    continue
                }
                throw error
            }
        }
    }

    private func runMiddleware(
        index: Int,
        request: HTTPRequest,
        body: [UInt8]
    ) async throws(HTTPClientError) -> HTTPClientResponse {
        guard index < configuration.middleware.count else {
            return try await executeCore(request, body: body)
        }
        let middleware = configuration.middleware[index]
        return try await middleware.intercept(request, body: body) {
            nextReq, nextBody throws(HTTPClientError) in
            try await self.runMiddleware(index: index &+ 1, request: nextReq, body: nextBody)
        }
    }

    private func executeCore(
        _ request: HTTPRequest,
        body: [UInt8]
    ) async throws(HTTPClientError) -> HTTPClientResponse {
        do {
            return try await withDeadline(configuration.requestTimeout) {
                try await self.follow(request, body: body)
            }
        }
        catch let error as HTTPClientError {
            throw error
        }
        catch is CancellationError {
            throw .cancelled
        }
        catch {
            throw .connectFailed("\(error)")
        }
    }

    /// Closes every pooled connection; further requests fail with ``HTTPClientError/connectionClosed``.
    public func shutdown() async {
        await pool.shutdown()
    }

    private func follow(_ initial: HTTPRequest, body: [UInt8]) async throws -> HTTPClientResponse {
        var request = initial
        var currentBody = body
        var redirects = 0
        while true {
            let origin = try HTTPOrigin(
                scheme: request.scheme,
                authority: request.effectiveAuthority
            )
            let raw = try await perform(request, body: currentBody, origin: origin)
            let status = raw.head.response.status
            let fields = raw.head.response.headerFields
            if origin.isSecure, let altSvcName = HTTPFieldName("alt-svc"),
                let altSvcVal = fields[altSvcName]
            {
                pool.observeAltSvc(altSvcVal, for: origin)
            }
            // RFC 9110 §15.4: 303 converts any non-HEAD method to GET with body stripped;
            // 301/302/307/308 follow for GET/HEAD, and 307/308 preserve method+body for all methods.
            let is303 = status.code == 303
            let isMethodPreserving = status.code == 307 || status.code == 308
            let isSafeMethod = request.method == .get || request.method == .head
            let followable =
                is303 || isMethodPreserving
                || (isSafeMethod && (status.code == 301 || status.code == 302))
            if followable, let location = fields[.location] {
                guard redirects < configuration.maxRedirects else {
                    throw HTTPClientError.redirectRefused(
                        "more than \(configuration.maxRedirects) redirects"
                    )
                }
                redirects += 1
                let next = try HTTPClientURL(location, relativeTo: origin, path: request.path)
                let nextOrigin = try HTTPOrigin(scheme: next.scheme, authority: next.authority)
                guard
                    configuration.redirectFilter(
                        nextOrigin.scheme,
                        nextOrigin.host,
                        nextOrigin.port
                    )
                else {
                    throw HTTPClientError.redirectRefused("\(nextOrigin)")
                }
                var nextFields = request.headerFields
                if nextOrigin != origin {
                    nextFields.removeAll(named: .authorization)
                    nextFields.removeAll(named: .cookie)
                    if let proxyAuth = HTTPFieldName("proxy-authorization") {
                        nextFields.removeAll(named: proxyAuth)
                    }
                }
                nextFields.removeAll(named: .host)
                var nextMethod = request.method
                if is303, request.method != .head {
                    nextMethod = .get
                    currentBody = []
                    nextFields.removeAll(named: .contentLength)
                    nextFields.removeAll(named: .contentType)
                    nextFields.removeAll(named: .contentEncoding)
                    nextFields.removeAll(named: .transferEncoding)
                }
                request = HTTPRequest(
                    method: nextMethod,
                    scheme: next.scheme,
                    authority: next.authority,
                    path: next.path,
                    headerFields: nextFields
                )
                continue
            }
            return try decoded(raw, method: request.method)
        }
    }

    private func decoded(
        _ raw: HTTPClientConnection.RawResponse, method: HTTPMethod
    ) throws -> HTTPClientResponse {
        var fields = raw.head.response.headerFields
        var body = raw.body
        if configuration.automaticDecompression {
            let encodings = fields.values(for: .contentEncoding)
            if !encodings.isEmpty, !body.isEmpty, method != .head {
                let ceiling: Int
                if let maxRatio = configuration.maxDecompressionRatio, maxRatio > 0 {
                    let ratioCap = body.count.multipliedReportingOverflow(by: maxRatio)
                    ceiling = min(
                        limits.maxBodySize,
                        ratioCap.overflow ? Int.max : ratioCap.partialValue
                    )
                }
                else {
                    ceiling = limits.maxBodySize
                }
                body = try ContentCodings.decode(
                    body,
                    encodings: encodings,
                    maxOutput: ceiling
                )
                // Remove Content-Encoding and restate Content-Length so callers and reverse
                // proxies never see stale wire coding/length headers on an identity body.
                fields.removeAll(named: .contentEncoding)
                _ = fields.setValue(String(body.count), for: .contentLength)
            }
        }
        return HTTPClientResponse(
            status: raw.head.response.status,
            headerFields: fields,
            body: body,
            httpVersion: HTTPClientProtocol(raw.head.version),
            tlsVersion: raw.tlsVersion
        )
    }

    func applyDefaultHeaders(to fields: inout HTTPFields, includeAcceptEncoding: Bool) {
        fields.removeAll(named: .host)
        if !fields.contains(.userAgent),
            let userAgent = configuration.userAgent, !userAgent.isEmpty
        {
            _ = fields.append(userAgent, for: .userAgent)
        }
        if includeAcceptEncoding, configuration.automaticDecompression,
            !fields.contains(.acceptEncoding)
        {
            _ = fields.append(ContentCodings.acceptEncoding, for: .acceptEncoding)
        }
    }

    /// One exchange on a pooled connection; an idempotent request that finds a reused keep-alive
    /// connection already closed by the server is retried once on a fresh dial (RFC 9112 §9.3.1).
    func preparedRequest(
        _ request: HTTPRequest,
        origin: HTTPOrigin,
        forBufferedExchange: Bool
    ) -> HTTPRequest {
        var fields = request.headerFields
        applyDefaultHeaders(to: &fields, includeAcceptEncoding: forBufferedExchange)
        return HTTPRequest(
            method: request.method,
            scheme: origin.scheme,
            authority: request.headerFields[.host] ?? origin.hostHeader,
            path: request.path,
            headerFields: fields
        )
    }

    private func performMultiplexed<D: MultiplexedClientDriver>(
        driver: D,
        version: HTTPVersion,
        request: HTTPRequest,
        body: [UInt8]
    ) async throws -> HTTPClientConnection.RawResponse {
        let res = try await driver.exchange(request, body: body, maxBodyBytes: limits.maxBodySize)
        let head: ResponseHead = (
            response: HTTPResponse(status: res.status, headerFields: res.headers),
            version: version,
            framing: .none
        )
        return HTTPClientConnection.RawResponse(
            head: head,
            body: res.body,
            tlsVersion: driver.tlsVersion
        )
    }

    private func perform(
        _ request: HTTPRequest,
        body: [UInt8],
        origin: HTTPOrigin
    ) async throws -> HTTPClientConnection.RawResponse {
        let wireRequest = preparedRequest(request, origin: origin, forBufferedExchange: true)
        let http1Request = try await proxied(request, origin: origin)
        let idempotent = request.method.isIdempotent
        var attempt = 0
        while true {
            attempt += 1
            let acquired = try await withDeadline(configuration.connectTimeout) {
                try await self.pool.acquire(origin)
            }
            switch acquired {
                case .http3(let driver, let fresh):
                    do {
                        return try await performMultiplexed(
                            driver: driver,
                            version: HTTPVersion(major: 3, minor: 0),
                            request: wireRequest,
                            body: body
                        )
                    }
                    catch {
                        if (error as? HTTPClientError) == .connectionClosed, !fresh, idempotent,
                            attempt == 1
                        {
                            continue
                        }
                        throw error
                    }
                case .http2(let driver, let fresh):
                    do {
                        return try await performMultiplexed(
                            driver: driver,
                            version: HTTPVersion(major: 2, minor: 0),
                            request: wireRequest,
                            body: body
                        )
                    }
                    catch {
                        if (error as? HTTPClientError) == .connectionClosed, !fresh, idempotent,
                            attempt == 1
                        {
                            continue
                        }
                        throw error
                    }
                case .http1(let connection, let fresh):
                    let bytes = try serialize(http1Request, body: body, origin: origin)
                    do {
                        let raw = try await connection.exchange(
                            bytes,
                            method: request.method,
                            limits: limits
                        )
                        await pool.release(connection)
                        return raw
                    }
                    catch {
                        connection.abort()
                        await connection.close()
                        await pool.release(connection)
                        let stale = (error as? HTTPClientError) == .connectionClosed
                        if stale, !fresh, idempotent, attempt == 1 {
                            continue
                        }
                        throw error
                    }
            }
        }
    }
}

/// Runs `operation` under `limit` when there is one (``withDeadline(_:clock:_:)``), else as it is.
func withIdleDeadline<T: Sendable>(
    _ limit: Duration?,
    _ operation: @escaping @Sendable () async throws -> T
) async throws -> T {
    guard let limit else {
        return try await operation()
    }
    return try await withDeadline(limit, operation)
}

/// Runs `operation`, cancelling it and throwing ``HTTPClientError/timedOut`` after `limit` on `clock`.
func withDeadline<T: Sendable>(
    _ limit: Duration,
    clock: some Clock<Duration> = ContinuousClock(),
    _ operation: @escaping @Sendable () async throws -> T
) async throws -> T {
    do {
        return try await withTimeLimit(limit, clock: clock, operation)
    }
    catch is TimeLimitExceeded {
        throw HTTPClientError.timedOut
    }
}
