// AemiHTTP's HTTPClient under the client benchmark's contract. CLIENT_VARIANT=portable selects the
// in-house TLS 1.3 stack instead of Network.framework's (the default on Apple platforms).
import BenchContract
import Foundation
import HTTPClient
import HTTPCore
import HTTPTLS

struct AemiFetcher: BenchFetcher {
    let client: HTTPClient

    init(proto: String, caPath: String) throws {
        var configuration = HTTPClientConfiguration()
        configuration.maxResponseBodyBytes = 512 << 20
        // The pool's two limits move together: idle connections beyond `maxIdleConnectionsPerHost`
        // are closed when no request waits, so with 64 in flight the default 16 reopens the rest.
        // Go's client here keeps 1024 idle, reqwest and undici are unbounded.
        configuration.maxConnectionsPerHost = 128
        configuration.maxIdleConnectionsPerHost = 128
        switch proto {
            case "h1": configuration.preferredProtocols = [.http1_1]
            case "h2": configuration.preferredProtocols = [.http2]
            case "h3": configuration.preferredProtocols = [.http3]
            default: throw UnsupportedProtocol()
        }
        if ProcessInfo.processInfo.environment["CLIENT_VARIANT"] == "portable" {
            guard proto != "h3" else { throw UnsupportedProtocol() }  // portable QUIC is Linux's
            configuration.tlsStack = .portable
        }
        if caPath != "-" {
            configuration.trustAnchors = try TLSTrustAnchors(
                pemBundle: String(contentsOfFile: caPath, encoding: .utf8))
        }
        client = HTTPClient(configuration: configuration)
    }

    func fetch(_ url: URL) async throws -> Int64 {
        let host = url.host() ?? ""
        let authority = url.port.map { "\(host):\($0)" } ?? host
        let request = HTTPRequest(
            method: .get, scheme: url.scheme, authority: authority,
            path: url.path(percentEncoded: true))
        return try await client.withResponse(request) { response in
            guard response.status.code / 100 == 2 else { throw UnsupportedProtocol() }
            var bytes: Int64 = 0
            while let chunk = try await response.next() { bytes += Int64(chunk.count) }
            return bytes
        }
    }

    func shutdown() async { await client.shutdown() }
}

await runBench(AemiFetcher.self)
