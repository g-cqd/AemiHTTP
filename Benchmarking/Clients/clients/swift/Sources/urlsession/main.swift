// URLSession under the client benchmark's contract: an ephemeral session, trusting only the given CA.
// URLSession negotiates HTTP/2 whenever the server offers it and has no public way to refuse, so
// HTTP/1.1 over TLS is not measurable (exit 3, N/A); HTTP/3 uses `assumesHTTP3Capable`.
import BenchContract
import Foundation
import Security

final class TrustDelegate: NSObject, URLSessionDelegate, Sendable {
    let anchors: [SecCertificate]

    init(anchors: [SecCertificate]) { self.anchors = anchors }

    func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler:
            @escaping @Sendable (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        guard !anchors.isEmpty, let trust = challenge.protectionSpace.serverTrust else {
            completionHandler(.performDefaultHandling, nil)
            return
        }
        SecTrustSetAnchorCertificates(trust, anchors as CFArray)
        SecTrustSetAnchorCertificatesOnly(trust, true)
        if SecTrustEvaluateWithError(trust, nil) {
            completionHandler(.useCredential, URLCredential(trust: trust))
        }
        else {
            completionHandler(.cancelAuthenticationChallenge, nil)
        }
    }
}

struct SessionFetcher: BenchFetcher {
    let session: URLSession
    let h3: Bool

    init(proto: String, caPath: String) throws {
        guard proto != "h1" || caPath == "-" else { throw UnsupportedProtocol() }
        h3 = proto == "h3"
        let anchors =
            caPath == "-"
            ? []
            : try pemCertificates(caPath)
                .compactMap {
                    SecCertificateCreateWithData(nil, $0 as CFData)
                }
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpMaximumConnectionsPerHost = 128
        session = URLSession(
            configuration: configuration, delegate: TrustDelegate(anchors: anchors),
            delegateQueue: nil)
    }

    func fetch(_ url: URL) async throws -> Int64 {
        var request = URLRequest(url: url)
        request.assumesHTTP3Capable = h3
        // `data(for:)`, the idiomatic call: `bytes(for:)` iterates byte by byte and would make a
        // large download measure the iterator, not URLSession.
        let (data, response) = try await session.data(for: request)
        guard (response as? HTTPURLResponse).map({ $0.statusCode / 100 == 2 }) == true else {
            throw URLError(.badServerResponse)
        }
        return Int64(data.count)
    }

    func shutdown() async { session.invalidateAndCancel() }
}

await runBench(SessionFetcher.self)
