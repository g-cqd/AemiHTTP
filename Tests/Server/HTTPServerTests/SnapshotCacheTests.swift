//
//  SnapshotCacheTests.swift
//  HTTPServerTests
//
//  TDD verification for Strategy 8 (RCU-style version-stamped per-connection snapshot caching,
//  grounded in McKenney & Slingwine, "Read-Copy Update: Using Execution History to Solve
//  Concurrency Problems", PDCS 1998 / USENIX 2004):
//  - `snapshotGeneration` is read via a single acquire atomic load (zero Mutex acquisition in the
//    steady state when no reload has occurred).
//  - When `reloadResponder(_:)` runs, the atomic generation advances and every persistent
//    connection immediately refreshes its local snapshot on the very next request head.
//

import HTTPCore
import HTTPTestSupport
import HTTPTransport
import Testing

@testable import HTTPServer

@Suite("RCU-style generation-stamped ResponderSnapshot caching")
struct SnapshotCacheTests {
    @Test("persistent keep-alive connection observes hot reload via generation mismatch")
    func keepAliveConnectionRefreshesOnGenerationBump() async {
        let server = HTTPServer(
            transport: FakeTransport(),
            responder: ClosureResponder { _, _, _ in
                ServerResponse(.init(status: .ok), body: Array("v1".utf8))
            }
        )

        var cached = server.currentSnapshot
        #expect(cached.generation == 0)
        #expect(server.snapshotGeneration == 0)

        let same = server.refreshSnapshotIfNeeded(&cached)
        #expect(!same)
        #expect(cached.generation == 0)

        server.reloadResponder(
            ClosureResponder { _, _, _ in
                ServerResponse(.init(status: .ok), body: Array("v2".utf8))
            }
        )
        #expect(server.snapshotGeneration == 1)

        let updated = server.refreshSnapshotIfNeeded(&cached)
        #expect(updated)
        #expect(cached.generation == 1)
    }

    @Test("concurrent reloads under contention monotonically advance generation")
    func concurrentReloadsStayConsistent() async {
        let server = HTTPServer(
            transport: FakeTransport(),
            responder: ClosureResponder { _, _, _ in ServerResponse(.init(status: .ok)) }
        )
        let reloads = 64
        await withTaskGroup(of: Void.self) { group in
            for idx in 1 ... reloads {
                group.addTask {
                    server.reloadResponder(
                        ClosureResponder { _, _, _ in
                            ServerResponse(.init(status: .ok), body: Array("\(idx)".utf8))
                        }
                    )
                }
            }
        }
        #expect(server.snapshotGeneration == UInt64(reloads))
        var cached = server.currentSnapshot
        #expect(cached.generation == UInt64(reloads))
        #expect(!server.refreshSnapshotIfNeeded(&cached))
    }
}
