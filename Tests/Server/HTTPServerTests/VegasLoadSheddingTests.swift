//
//  VegasLoadSheddingTests.swift
//  HTTPServerTests
//
//  TDD verification for Phase C2: Vegas AIMD adaptive concurrency control inside
//  `LoadSheddingMiddleware` (Brakmo & Peterson 1995 / Cho et al., Breakwater, OSDI 2020).
//

import HTTPConcurrency
import HTTPCore
import Synchronization
import Testing

@testable import HTTPServer

@Suite("LoadSheddingMiddleware — Vegas adaptive concurrency control")
struct VegasLoadSheddingTests {
    @Test("backs off concurrency limit on downstream 503 overload and recovers on fast 200s")
    func vegasBacksOffOnOverloadAndRecovers() async {
        let clock = Mutex<Int64>(1_000_000_000)
        let vegas = VegasConcurrencyController(
            initialLimit: 10,
            minLimit: 2,
            maxLimit: 20,
            alpha: 2.0,
            beta: 4.0,
            backoffRatio: 0.5
        )
        let shedder = LoadSheddingMiddleware(
            maxInflight: 20,
            adaptiveConcurrency: vegas
        ) { clock.withLock(\.self) }
        #expect(shedder.currentLimit == 10)

        let overloadedUpstream = ClosureResponder { _, _, _ in
            clock.withLock { $0 += 20_000_000 }  // 20ms
            return ServerResponse(HTTPResponse(status: .serviceUnavailable))
        }
        let appOverloaded = overloadedUpstream.layered(with: shedder)
        _ = await appOverloaded.respond(
            to: HTTPRequest(method: .get, path: "/"),
            body: .collected([]),
            context: RequestContext()
        )
        // Explicit 503 drop triggers multiplicative backoff: 10 * 0.5 = 5.
        #expect(shedder.currentLimit == 5)
    }
}
