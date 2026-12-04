//
//  ActiveHealthProber.swift
//  HTTPProxy
//
//  Periodic active HTTP health probing for ``ReverseProxyResponder``. Probes each configured
//  upstream with `GET <path>` on a fixed interval; any `2xx`/`3xx` response marks the upstream
//  healthy (clearing passive ejection immediately), while transport errors or `4xx`/`5xx` mark it
//  unhealthy until a subsequent probe succeeds.
//

internal import HTTPClient
internal import HTTPCore

/// Runs periodic health sweeps against an ``UpstreamPoolState``.
enum ActiveHealthProber {
    static func probeOnce(
        pool: UpstreamPoolState,
        client: HTTPClient,
        check: ActiveHealthCheck
    ) async {
        let upstreams = pool.allUpstreams()
        await withTaskGroup(of: (ProxyUpstream, Bool).self) { group in
            for upstream in upstreams {
                group.addTask {
                    let healthy = await probeSingle(
                        upstream: upstream,
                        client: client,
                        check: check
                    )
                    return (upstream, healthy)
                }
            }
            for await (upstream, healthy) in group {
                pool.markActiveHealth(upstream, healthy: healthy)
            }
        }
    }

    static func runLoop(
        pool: UpstreamPoolState,
        client: HTTPClient,
        check: ActiveHealthCheck
    ) async {
        while !Task.isCancelled {
            await probeOnce(pool: pool, client: client, check: check)
            do {
                try await Task.sleep(for: check.interval)
            }
            catch {
                return
            }
        }
    }

    private static func probeSingle(
        upstream: ProxyUpstream,
        client: HTTPClient,
        check: ActiveHealthCheck
    ) async -> Bool {
        let request = HTTPRequest(
            method: .get,
            scheme: upstream.scheme,
            authority: upstream.authority,
            path: check.path
        )
        do {
            return try await withThrowingTaskGroup(of: Bool.self) { group in
                group.addTask {
                    try await client.withResponse(request, body: .empty) { response in
                        _ = try? await response.collect()
                        return response.status.code >= 200 && response.status.code < 400
                    }
                }
                group.addTask {
                    try await Task.sleep(for: check.timeout)
                    return false
                }
                let result = try await group.next() ?? false
                group.cancelAll()
                return result
            }
        }
        catch {
            return false
        }
    }
}
