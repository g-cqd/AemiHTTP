//
//  HTTPClient+Exchange.swift
//  HTTPClient
//
//  Streaming execution helpers and HTTP/1.1 wire serialization for ``HTTPClient``.
//

internal import HTTP1
internal import HTTPCore

extension HTTPClient {
    func dispatchStreaming<T: Sendable>(
        acquired: PooledConnection,
        request: HTTPRequest,
        origin: HTTPOrigin,
        headBytes: [UInt8],
        body: HTTPClientBody,
        expectContinue: Bool,
        handler: @Sendable (HTTPClientStreamingResponse) async throws -> T
    ) async throws -> T {
        let poolRef = pool
        let wrappedHandler: @Sendable (HTTPClientStreamingResponse) async throws -> T = {
            response in
            if origin.isSecure,
                let altSvcName = HTTPFieldName("alt-svc"),
                let altSvcVal = response.headerFields[altSvcName]
            {
                poolRef.observeAltSvc(altSvcVal, for: origin)
            }
            return try await handler(response)
        }
        switch acquired {
            case .http3(let driver, _):
                let wire = preparedRequest(request, origin: origin, forBufferedExchange: false)
                return try await driver.withStreamingResponse(
                    request: wire,
                    body: body,
                    idleTimeout: configuration.streamIdleTimeout,
                    wrappedHandler
                )
            case .http2(let driver, _):
                let wire = preparedRequest(request, origin: origin, forBufferedExchange: false)
                return try await driver.withStreamingResponse(
                    request: wire,
                    body: body,
                    idleTimeout: configuration.streamIdleTimeout,
                    wrappedHandler
                )
            case .http1(let connection, _):
                return try await streamOverHTTP1(
                    connection: connection,
                    headBytes: headBytes,
                    body: body,
                    method: request.method,
                    expectContinue: expectContinue,
                    handler: wrappedHandler
                )
        }
    }

    func streamOverHTTP1<T: Sendable>(
        connection: HTTPClientConnection,
        headBytes: [UInt8],
        body: HTTPClientBody,
        method: HTTPMethod,
        expectContinue: Bool,
        handler: @Sendable (HTTPClientStreamingResponse) async throws -> T
    ) async throws -> T {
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
        do {
            let stateBox = StreamingReaderBox(initialReader)
            let response = HTTPClientStreamingResponse(
                status: head.response.status,
                headerFields: head.response.headerFields,
                httpVersion: HTTPClientProtocol(head.version),
                tlsVersion: connection.tlsVersion,
                idleTimeout: configuration.streamIdleTimeout
            ) {
                try await stateBox.next(from: connection, limits: bodyLimits)
            }
            let result = try await handler(response)
            let finished = await stateBox.isComplete
            if !finished {
                await connection.markUnreusable()
                await connection.close()
            }
            await pool.release(connection)
            return result
        }
        catch {
            connection.abort()
            await connection.close()
            await pool.release(connection)
            throw error
        }
    }

    func serialize(
        _ request: HTTPRequest, body: [UInt8], origin: HTTPOrigin
    ) throws -> [UInt8] {
        var fields = request.headerFields
        fields.removeAll(named: .host)
        if !fields.contains(.userAgent),
            let userAgent = configuration.userAgent, !userAgent.isEmpty
        {
            _ = fields.append(userAgent, for: .userAgent)
        }
        if configuration.automaticDecompression, !fields.contains(.acceptEncoding) {
            _ = fields.append(ContentCodings.acceptEncoding, for: .acceptEncoding)
        }
        let wire = HTTPRequest(
            method: request.method,
            scheme: origin.scheme,
            authority: origin.hostHeader,
            path: request.path,
            headerFields: fields
        )
        do {
            return try RequestSerializer.serialize(wire, body: body)
        }
        catch {
            throw HTTPClientError.invalidRequest("\(error)")
        }
    }

    func serializeStreamingHead(
        _ request: HTTPRequest, body: HTTPClientBody, origin: HTTPOrigin
    ) throws -> (bytes: [UInt8], expectContinue: Bool) {
        var fields = request.headerFields
        let wireHost = fields[.host] ?? origin.hostHeader
        fields.removeAll(named: .host)
        if !fields.contains(.userAgent),
            let userAgent = configuration.userAgent, !userAgent.isEmpty
        {
            _ = fields.append(userAgent, for: .userAgent)
        }
        let expectContinue =
            fields[.expect]?.lowercased() == "100-continue"
        let declaredLength: Int
        switch body {
            case .empty:
                declaredLength = 0
            case .bytes(let data):
                declaredLength = data.count
            case .stream(let contentLength, _):
                if let contentLength {
                    fields.removeAll(named: .transferEncoding)
                    _ = fields.setValue(String(contentLength), for: .contentLength)
                    declaredLength = contentLength
                }
                else {
                    fields.removeAll(named: .contentLength)
                    _ = fields.setValue("chunked", for: .transferEncoding)
                    declaredLength = 0
                }
        }
        let wire = HTTPRequest(
            method: request.method,
            scheme: origin.scheme,
            authority: wireHost,
            path: request.path,
            headerFields: fields
        )
        var head: [UInt8] = []
        do {
            try RequestSerializer.serializeHead(wire, bodyLength: declaredLength, into: &head)
        }
        catch {
            throw HTTPClientError.invalidRequest("\(error)")
        }
        return (head, expectContinue)
    }
}
