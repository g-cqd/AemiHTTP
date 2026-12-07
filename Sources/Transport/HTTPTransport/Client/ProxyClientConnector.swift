//
//  ProxyClientConnector.swift
//  HTTPTransport
//
//  Outbound connections through a proxy for the portable stack: TCP to the proxy, then a tunnel to
//  the target (ProxyTunnel). The proxy is the caller's configuration and is dialed as given; the
//  address filter is about the target, so with a filter the target is resolved here and only a
//  permitted address is handed to the proxy, which then has nothing to resolve.
//

/// Connects to a target through a ``ProxyHop``.
public enum ProxyClientConnector {
    /// A tunnel to `host:port` through `hop`, ready for TLS or HTTP/1.1.
    ///
    /// With an `addressFilter`, up to three permitted addresses are tried in RFC 8305 order, each
    /// through a fresh proxy connection; without one, the proxy resolves `host`.
    public static func connect(
        host: String,
        port: UInt16,
        via hop: ProxyHop,
        addressFilter: (@Sendable (IPAddress) -> Bool)? = nil
    ) async throws -> any TransportConnection {
        let targets: [ProxyTunnel.Target]
        if let addressFilter {
            let candidates = try await TCPClientConnector.permittedCandidates(
                host: host,
                port: port,
                addressFilter: addressFilter
            )
            targets = candidates.compactMap(\.ip).prefix(3).map { .address($0, port: port) }
        }
        else {
            targets = [.name(host, port: port)]
        }
        var lastError: any Error = TransportError.ioFailed("no address for \(host)")
        for target in targets {
            let connection = try await connectToProxy(hop)
            do {
                try await ProxyTunnel.establish(hop, to: target, over: connection)
                return connection
            }
            catch let error as CancellationError {
                await connection.close()
                throw error
            }
            catch {
                await connection.close()
                lastError = error
            }
        }
        throw lastError
    }

    /// A plain connection to the proxy itself, for absolute-form requests (RFC 9112 §3.2.2).
    public static func connectToProxy(_ hop: ProxyHop) async throws -> any TransportConnection {
        do {
            return try await TCPClientConnector.connect(host: hop.host, port: hop.port)
        }
        catch let error as CancellationError {
            throw error
        }
        catch {
            throw TransportError.ioFailed("proxy \(hop.host):\(hop.port) unreachable: \(error)")
        }
    }
}
