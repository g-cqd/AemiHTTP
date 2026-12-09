//
//  HTTPClient+OpenResponse.swift
//  HTTPClient
//
//  Non-scoped streaming entry point ``HTTPClient/openResponse(_:body:)`` across HTTP/1.1,
//  HTTP/2, and HTTP/3.
//

internal import HTTP1
public import HTTPCore

extension HTTPClient {
    /// Sends `request` with optional streamed `body` and returns a non-scoped
    /// ``HTTPClientOpenResponse`` whose ``HTTPClientOpenResponse/body`` can be iterated freely
    /// across scopes.
    ///
    /// Does not follow redirects or auto-decompress. The underlying connection lease (HTTP/1.1)
    /// or multiplexed stream (HTTP/2, HTTP/3) is released automatically when the body drains to
    /// EOF, when ``HTTPClientOpenResponse/cancel()`` is called, when reading throws, or when the
    /// response is deallocated.
    public func openResponse(
        _ request: HTTPRequest,
        body: HTTPClientBody = .empty
    ) async throws -> HTTPClientOpenResponse {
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
                let response = try await openAcquiredResponse(
                    acquired: acquired,
                    request: request,
                    origin: origin,
                    headBytes: headBytes,
                    body: body,
                    expectContinue: expectContinue
                )
                if origin.isSecure,
                    let altSvcName = HTTPFieldName("alt-svc"),
                    let altSvcVal = response.headerFields[altSvcName]
                {
                    pool.observeAltSvc(altSvcVal, for: origin)
                }
                return response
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

    private func openAcquiredResponse(
        acquired: PooledConnection,
        request: HTTPRequest,
        origin: HTTPOrigin,
        headBytes: [UInt8],
        body: HTTPClientBody,
        expectContinue: Bool
    ) async throws -> HTTPClientOpenResponse {
        switch acquired {
            case .http3(let driver, _):
                let wire = preparedRequest(request, origin: origin, forBufferedExchange: false)
                return try await driver.openStreamingResponse(
                    request: wire,
                    body: body,
                    idleTimeout: configuration.streamIdleTimeout
                )
            case .http2(let driver, _):
                let wire = preparedRequest(request, origin: origin, forBufferedExchange: false)
                return try await driver.openStreamingResponse(
                    request: wire,
                    body: body,
                    idleTimeout: configuration.streamIdleTimeout
                )
            case .http1(let connection, _):
                return try await openHTTP1Response(
                    connection: connection,
                    headBytes: headBytes,
                    body: body,
                    method: request.method,
                    expectContinue: expectContinue
                )
        }
    }

    private func openHTTP1Response(
        connection: HTTPClientConnection,
        headBytes: [UInt8],
        body: HTTPClientBody,
        method: HTTPMethod,
        expectContinue: Bool
    ) async throws -> HTTPClientOpenResponse {
        let bodyLimits = limits
        let (head, initialReader): (ResponseHead, HTTPClientConnection.BodyReaderState)
        do {
            (head, initialReader) = try await connection.startStreamingExchange(
                headBytes: headBytes,
                body: body,
                method: method,
                expectContinue: expectContinue,
                limits: bodyLimits,
                idleTimeout: configuration.streamIdleTimeout
            )
        }
        catch {
            connection.abort()
            await connection.close()
            await pool.release(connection)
            throw error
        }
        let stateBox = StreamingReaderBox(initialReader)
        let poolRef = pool
        return HTTPClientOpenResponse(
            status: head.response.status,
            headerFields: head.response.headerFields,
            httpVersion: HTTPClientProtocol(head.version),
            tlsVersion: connection.tlsVersion,
            idleTimeout: configuration.streamIdleTimeout,
            nextChunk: {
                try await stateBox.next(from: connection, limits: bodyLimits)
            },
            onRelease: { drained in
                let complete: Bool
                if drained {
                    complete = await stateBox.isComplete
                }
                else {
                    complete = false
                }
                if !complete {
                    connection.abort()
                    await connection.markUnreusable()
                    await connection.close()
                }
                await poolRef.release(connection)
            }
        )
    }
}

extension MultiplexedClientDriver {
    /// Opens a non-scoped streaming response whose stream is cancelled on early cancel/error/deinit.
    func openStreamingResponse(
        request: HTTPRequest,
        body: HTTPClientBody,
        idleTimeout: Duration?
    ) async throws -> HTTPClientOpenResponse {
        let (streamID, head, channel) = try await withIdleDeadline(idleTimeout) {
            try await self.startStream(request: request, body: body)
        }
        return HTTPClientOpenResponse(
            status: head.status,
            headerFields: head.headerFields,
            httpVersion: httpVersion,
            tlsVersion: tlsVersion,
            idleTimeout: idleTimeout,
            nextChunk: {
                try await channel.next()
            },
            onRelease: { drained in
                if !drained || !channel.isComplete {
                    await self.cancelStream(streamID)
                }
            }
        )
    }
}
