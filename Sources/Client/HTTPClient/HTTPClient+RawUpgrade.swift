//
//  HTTPClient+RawUpgrade.swift
//  HTTPClient
//
//  ADR 0020: raw HTTP/1.1 `101 Switching Protocols` connection opener on ``HTTPClient`` for
//  protocol-agnostic upgrade tunneling (such as WebSocket reverse-proxy tunneling). Uses the
//  client's configured TLS stack, trust anchors, `resolveOverrides`, `connectAddressFilter`, and
//  hands ownership of the unpooled connection to the caller on `101`.
//

internal import HTTP1
public import HTTPCore

extension HTTPClient {
    /// Opens an unpooled HTTP/1.1 connection and performs a raw `Upgrade` exchange.
    ///
    /// Transmits `request` verbatim (preserving `Upgrade` and `Connection` headers) and returns
    /// either the upgraded raw connection (`101`) or the upstream's non-101 rejection response.
    public func openRawUpgrade(_ request: HTTPRequest) async throws -> HTTPClientUpgradeOutcome {
        let origin = try HTTPOrigin(
            scheme: request.scheme,
            authority: request.authority ?? request.effectiveAuthority
        )
        let dialHost = HTTPClientConfiguration.resolveConnectHost(
            host: origin.host,
            port: origin.port,
            overrides: configuration.resolveOverrides
        )
        let connection = try await withDeadline(configuration.connectTimeout) {
            try await HTTPClientConnection.open(
                origin: origin,
                tls: HTTPClientTLSSettings(self.configuration, sessionCache: nil),
                alpnProtocols: ["http/1.1"],
                addressFilter: self.configuration.connectAddressFilter,
                proxy: nil,
                connectHost: dialHost
            )
        }
        do {
            let wire = try serializeRawUpgradeHead(request, origin: origin)
            try await connection.write(wire)
            let (head, headLength) = try await connection.readHead(
                method: request.method,
                limits: limits
            )
            await connection.consume(headLength)
            if head.response.status.code == 101 {
                let trailing = await connection.drainPlaintext()
                return .upgraded(
                    HTTPClientRawUpgrade(
                        response: head.response,
                        initialBytes: trailing,
                        connection: connection
                    )
                )
            }
            let body = (try? await connection.readBody(head.framing, limits: limits)) ?? []
            connection.abort()
            await connection.close()
            return .rejected(head.response, body)
        }
        catch {
            connection.abort()
            await connection.close()
            throw error
        }
    }

    private func serializeRawUpgradeHead(
        _ request: HTTPRequest,
        origin: HTTPOrigin
    ) throws -> [UInt8] {
        var prepared = request
        if !prepared.headerFields.contains(.host) {
            _ = prepared.headerFields.setValue(origin.hostHeader, for: .host)
        }
        var wire: [UInt8] = []
        try RequestSerializer.serializeHead(prepared, bodyLength: 0, into: &wire)
        return wire
    }
}
