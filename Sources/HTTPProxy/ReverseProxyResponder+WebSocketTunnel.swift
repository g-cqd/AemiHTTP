//
//  ReverseProxyResponder+WebSocketTunnel.swift
//  HTTPProxy
//
//  ADR 0020: ``WebSocketTunnelResponder`` implementation on ``ReverseProxyResponder``.
//  Forwards HTTP/1.1 `Upgrade: websocket` and HTTP/2 RFC 8441 Extended CONNECT `:protocol: websocket`
//  as an HTTP/1.1 RFC 6455 `Upgrade: websocket` request upstream, validates `Sec-WebSocket-Accept`
//  (RFC 6455 §4.2.2), respects `HostPolicy`, `stripPathPrefix`, `Via` loop detection,
//  `resolveOverrides`, and `dialRetryDuration`, and returns a ``WebSocketTunnelSession`` for raw
//  bidirectional splicing.
//

internal import Foundation
internal import HTTPClient
public import HTTPCore
public import HTTPServer
internal import Synchronization
internal import WebSocket

extension ReverseProxyResponder: WebSocketTunnelResponder {
    /// Reverse proxy always supports WebSocket tunneling to its configured upstreams.
    public var supportsWebSocketTunneling: Bool { true }

    /// Opens an upstream WebSocket byte tunnel for `request` (HTTP/1.1 Upgrade or HTTP/2 Extended
    /// CONNECT when `isExtendedConnect` is `true`).
    public func openWebSocketTunnel(
        for request: HTTPRequest,
        context: RequestContext,
        isExtendedConnect: Bool
    ) async -> WebSocketTunnelOutcome {
        if hasForwardingLoop(request.headerFields) {
            return .rejected(proxyError(.loopDetected, reason: "proxy_loop_detected"))
        }

        let wsKey: String
        if isExtendedConnect {
            wsKey = Self.randomWebSocketKey()
        }
        else {
            guard
                let clientKey = request.headerFields[.secWebSocketKey]?
                    .trimmingCharacters(in: .whitespaces),
                !clientKey.isEmpty
            else {
                return .rejected(ServerResponse(HTTPResponse(status: .badRequest)))
            }
            wsKey = clientKey
        }
        let expectedAccept = WebSocketHandshake.accept(for: wsKey)

        let deadline = ContinuousClock.now + dialRetryDuration
        var backoff: Duration = .milliseconds(25)

        while true {
            guard let upstream = pool.acquire(policy: balancing) else {
                return .rejected(proxyError(.badGateway, reason: "destination_unavailable"))
            }
            let outbound = buildWebSocketUpgradeRequest(
                from: request,
                upstream: upstream,
                context: context,
                webSocketKey: wsKey
            )
            let releaseOnce = makeReleaseOnce(for: upstream)

            do {
                switch try await client.openRawUpgrade(outbound) {
                    case .rejected(let upstreamResponse, let bodyBytes):
                        let isServerError =
                            upstreamResponse.status.code >= 502
                            && upstreamResponse.status.code <= 504
                        releaseOnce(isServerError)
                        var fields = HopByHopHeaders.stripping(from: upstreamResponse.headerFields)
                        _ = fields.append("1.1 \(proxyPseudonym)", for: .via)
                        return .rejected(
                            ServerResponse(
                                HTTPResponse(status: upstreamResponse.status, headerFields: fields),
                                body: bodyBytes
                            )
                        )
                    case .upgraded(let upgraded):
                        let acceptOK = Self.isValidWebSocketAccept(
                            upgraded.response,
                            expectedAccept: expectedAccept
                        )
                        guard acceptOK else {
                            await upgraded.close()
                            releaseOnce(true)
                            return .rejected(
                                proxyError(.badGateway, reason: "invalid_websocket_accept")
                            )
                        }
                        let downstreamResponse = buildDownstreamUpgradeResponse(
                            from: upgraded.response,
                            isExtendedConnect: isExtendedConnect
                        )
                        let session = WebSocketTunnelSession(
                            response: downstreamResponse,
                            initialUpstreamBytes: upgraded.initialBytes,
                            readFromUpstream: { try await upgraded.read() },
                            writeToUpstream: { try await upgraded.write($0) },
                            close: {
                                await upgraded.close()
                                releaseOnce(false)
                            }
                        )
                        return .opened(session)
                }
            }
            catch {
                releaseOnce(true)
                let now = ContinuousClock.now
                let retryable = Self.isRetryableDialError(error, allowReset: true)
                guard dialRetryDuration > .zero, retryable, !Task.isCancelled, now < deadline else {
                    return .rejected(proxyError(.badGateway, reason: "connection_refused"))
                }
                let remaining = deadline - now
                try? await Task.sleep(for: min(backoff, remaining))
                guard !Task.isCancelled else {
                    return .rejected(proxyError(.badGateway, reason: "connection_refused"))
                }
                backoff = min(backoff * 2, .milliseconds(200))
            }
        }
    }

    private func buildWebSocketUpgradeRequest(
        from request: HTTPRequest,
        upstream: ProxyUpstream,
        context: RequestContext,
        webSocketKey: String
    ) -> HTTPRequest {
        var outbound = buildOutboundRequest(from: request, upstream: upstream, context: context)
        // RFC 6455 §4.1: upstream WebSocket handshake is always HTTP/1.1 GET with Upgrade headers.
        outbound.method = .get
        _ = outbound.headerFields.setValue("Upgrade", for: .connection)
        _ = outbound.headerFields.setValue("websocket", for: .upgrade)
        _ = outbound.headerFields.setValue(webSocketKey, for: .secWebSocketKey)
        if !outbound.headerFields.contains(.secWebSocketVersion) {
            _ = outbound.headerFields.setValue("13", for: .secWebSocketVersion)
        }
        return outbound
    }

    private func buildDownstreamUpgradeResponse(
        from upstreamResponse: HTTPResponse,
        isExtendedConnect: Bool
    ) -> HTTPResponse {
        if isExtendedConnect {
            // RFC 8441 §5: Extended CONNECT completes with 200 OK and negotiated WebSocket headers
            // (no HTTP/1.1 Upgrade/Connection/Sec-WebSocket-Accept headers).
            var fields = HopByHopHeaders.stripping(from: upstreamResponse.headerFields)
            fields.removeAll(named: .secWebSocketAccept)
            _ = fields.append("1.1 \(proxyPseudonym)", for: .via)
            return HTTPResponse(status: .ok, headerFields: fields)
        }
        var fields = upstreamResponse.headerFields
        _ = fields.append("1.1 \(proxyPseudonym)", for: .via)
        return HTTPResponse(status: .switchingProtocols, headerFields: fields)
    }

    private static func isValidWebSocketAccept(
        _ response: HTTPResponse,
        expectedAccept: String
    ) -> Bool {
        guard response.status.code == 101 else {
            return false
        }
        let hasWebSocketUpgrade = response.headerFields.values(for: .upgrade)
            .contains { $0.trimmingCharacters(in: .whitespaces).lowercased() == "websocket" }
        guard hasWebSocketUpgrade else {
            return false
        }
        let actualAccept = response.headerFields[.secWebSocketAccept]?
            .trimmingCharacters(in: .whitespaces)
        return actualAccept == expectedAccept
    }

    /// Generates a fresh 16-byte random base64 `Sec-WebSocket-Key` (RFC 6455 §4.1).
    private static func randomWebSocketKey() -> String {
        var bytes = [UInt8](repeating: 0, count: 16)
        for index in bytes.indices {
            bytes[index] = UInt8.random(in: 0 ... 255)
        }
        return Data(bytes).base64EncodedString()
    }
}
