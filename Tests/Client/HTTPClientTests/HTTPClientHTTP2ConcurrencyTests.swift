//
//  HTTPClientHTTP2ConcurrencyTests.swift
//  HTTPClientTests
//
//  Many requests in flight on one HTTP/2 connection to a fast server: a whole response can arrive
//  while the request that opened its stream still waits to flush. Each request must get its
//  response, once, with no retry hiding a lost one (the server would then see it twice).
//

#if canImport(Network) && canImport(Security)

    internal import HTTPClient
    internal import HTTPCore
    internal import HTTPTestSupport
    internal import HTTPTLS
    internal import Synchronization
    import Testing

    @Suite("HTTPClient — HTTP/2 under concurrency", .realNetwork, .serialized)
    struct HTTPClientHTTP2ConcurrencyTests {
        @Test(
            "64 requests in flight each get their response, and the server sees each once",
            arguments: [HTTPClientTLSStack.portable, .platform])
        func everyRequestAnsweredOnce(stack: HTTPClientTLSStack) async throws {
            let served = Mutex(0)
            let failures = Mutex<[String]>([])
            let requests = 3_000
            let countRequest: @Sendable () -> Void = { served.withLock { $0 += 1 } }
            try await HTTPSTestServer.withServer(onRequest: countRequest) { port, certificate in
                var configuration = HTTPClientConfiguration()
                configuration.tlsStack = stack
                configuration.trustAnchors = try TLSTrustAnchors(rootsDER: [certificate])
                let client = HTTPClient(configuration: configuration)
                await withTaskGroup(of: Void.self) { group in
                    for index in 0 ..< requests {
                        if index >= 64 { await group.next() }
                        group.addTask {
                            do {
                                let response = try await client.get("https://localhost:\(port)/")
                                if response.status != .ok || response.httpVersion != .http2 {
                                    failures.withLock { $0.append("\(response.status)") }
                                }
                            }
                            catch {
                                failures.withLock { $0.append("\(error)") }
                            }
                        }
                    }
                }
                await client.shutdown()
            }
            #expect(failures.withLock(\.self).isEmpty)
            #expect(served.withLock(\.self) == requests, "requests were sent more than once")
        }
    }
#endif
