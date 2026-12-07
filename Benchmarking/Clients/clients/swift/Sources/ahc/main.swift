// AsyncHTTPClient (SwiftNIO) under the client benchmark's contract. HTTP/1.1 or HTTP/2 by ALPN;
// no HTTP/3 (exit 3, N/A).
import AsyncHTTPClient
import BenchContract
import Foundation
import NIOCore
import NIOSSL

struct AHCFetcher: BenchFetcher {
    let client: HTTPClient

    init(proto: String, caPath: String) throws {
        var configuration = HTTPClient.Configuration()
        switch proto {
            case "h1": configuration.httpVersion = .http1Only
            case "h2": configuration.httpVersion = .automatic
            default: throw UnsupportedProtocol()
        }
        configuration.connectionPool = .init(
            idleTimeout: .seconds(60), concurrentHTTP1ConnectionsPerHostSoftLimit: 128)
        if caPath != "-" {
            var tls = TLSConfiguration.makeClientConfiguration()
            tls.trustRoots = .certificates(try NIOSSLCertificate.fromPEMFile(caPath))
            configuration.tlsConfiguration = tls
        }
        client = HTTPClient(eventLoopGroupProvider: .singleton, configuration: configuration)
    }

    func fetch(_ url: URL) async throws -> Int64 {
        let response = try await client.execute(
            HTTPClientRequest(url: url.absoluteString), timeout: .seconds(60))
        guard response.status.code / 100 == 2 else { throw HTTPClientError.invalidURL }
        var bytes: Int64 = 0
        for try await chunk in response.body { bytes += Int64(chunk.readableBytes) }
        return bytes
    }

    func shutdown() async { try? await client.shutdown() }
}

await runBench(AHCFetcher.self)
