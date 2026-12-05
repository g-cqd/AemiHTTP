//
//  OTPControlPlaneAndPhiTests.swift
//  HTTPProxyTests
//
//  TDD verification for Phase D:
//  - `PhiAccrualDetector` (Hayashibara et al., SRDS 2004)
//  - `ReverseProxyResponder.runDiscovery(_:)` dynamic upstream updates
//  - `AdminControlPlane` local-only `0600` UNIX socket serving `/admin/v1/status` & `/admin/v1/reload`
//

import Foundation
import HTTPConcurrency
import HTTPCore
import HTTPProxy
import HTTPTestSupport
import Synchronization
import Testing

#if canImport(Darwin)
    internal import Darwin
#elseif canImport(Glibc)
    internal import Glibc
#endif

@Suite("Phase D — PhiAccrualDetector, UpstreamDiscovery & AdminControlPlane")
struct OTPControlPlaneAndPhiTests {
    @Test("PhiAccrualDetector stays available under steady heartbeats and trips on stall")
    func phiAccrualFailureDetection() {
        var detector = PhiAccrualDetector(threshold: 8.0, minStdDevSeconds: 0.1)
        for i in 0 ..< 10 {
            detector.heartbeat(at: Int64(i + 1) * 1_000_000_000)
        }
        let last: Int64 = 10_000_000_000
        #expect(detector.isAvailable(at: last + 800_000_000))
        #expect(detector.phi(at: last + 800_000_000) < 2.0)

        #expect(!detector.isAvailable(at: last + 5_000_000_000))
        #expect(detector.phi(at: last + 5_000_000_000) >= 8.0)

        detector.heartbeat(at: last + 5_100_000_000)
        #expect(detector.isAvailable(at: last + 5_200_000_000))
    }

    @Test("ReverseProxyResponder.runDiscovery dynamically updates upstream snapshots")
    func dynamicUpstreamDiscovery() async {
        let proxy = ReverseProxyResponder(
            upstreams: [ProxyUpstream(host: "127.0.0.1", port: 9_001)]
        )
        #expect(proxy.upstreamSnapshots().map(\.url) == ["http://127.0.0.1:9001"])

        let (stream, cont) = AsyncStream.makeStream(of: [ProxyUpstream].self)
        let discovery = Task { await proxy.runDiscovery(stream) }
        cont.yield([
            ProxyUpstream(host: "127.0.0.1", port: 9_002),
            ProxyUpstream(host: "127.0.0.1", port: 9_003)
        ])
        cont.finish()
        await discovery.value

        #expect(
            proxy.upstreamSnapshots().map(\.url)
                == ["http://127.0.0.1:9002", "http://127.0.0.1:9003"]
        )
    }

    @Test(
        "AdminControlPlane binds a 0600 UNIX socket and serves /admin/v1/status & /admin/v1/reload",
        .realNetwork,
        .timeLimit(TestLivenessBudget.timeLimit(minutes: 1)))
    func adminControlPlaneUnixSocketAndPermissions() async throws {
        let sockPath = "/tmp/ah-admin-test-\(UUID().uuidString.prefix(8)).sock"
        defer { _ = unlink(sockPath) }

        let spy = TaskProviderSpy(label: "admin-plane")
        let reloaded = Atomic<Bool>(false)
        let plane = try AdminControlPlane(
            socketPath: sockPath,
            statusProvider: {
                AdminStatusSnapshot(
                    service: "test-stack",
                    pid: getpid(),
                    processes: [],
                    sites: ["edge": []]
                )
            },
            onReload: {
                reloaded.store(true, ordering: .releasing)
            },
            taskProvider: spy
        )

        let runTask = Task { try? await plane.run() }
        var ready = false
        for _ in 0 ..< 200 {
            var st = stat()
            if unsafe stat(sockPath, &st) == 0, (st.st_mode & 0o777) == 0o600 {
                ready = true
                break
            }
            try await Task.sleep(for: .milliseconds(10))
        }
        #expect(ready)

        let statusRaw = try AdminControlPlane.sendRequest(
            socketPath: sockPath, method: "GET", path: "/admin/v1/status"
        )
        #expect(statusRaw.contains("200 OK"))
        #expect(statusRaw.contains(#""service":"test-stack""#))

        let reloadRaw = try AdminControlPlane.sendRequest(
            socketPath: sockPath, method: "POST", path: "/admin/v1/reload"
        )
        #expect(reloadRaw.contains("200 OK"))
        let didReload = reloaded.load(ordering: .acquiring)
        #expect(didReload)

        await plane.shutdown(within: .milliseconds(200))
        runTask.cancel()
        try await spy.waitForAllTasks()
    }
}
