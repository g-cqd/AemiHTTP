//
//  ServiceStackRuntime.swift
//  HTTPProxy
//
//  Coordinates multiple live ``HTTPServer`` listeners and a ``ProcessSupervisor`` from one
//  ``ServiceStack`` definition, with atomic zero-downtime live reload (`reload(to:)`):
//  - Existing listeners on the same `(host, port)` swap their responder in place via
//    ``HTTPServer/reloadResponder(_:)`` (G4a generation-atomic handoff — zero dropped connections!).
//  - Newly added listeners start; removed listeners drain gracefully via ``HTTPServer/shutdown(within:)``.
//  - Active health-check loops restart cleanly for the updated upstream pools.
//  - Managed child processes are reconciled via ``ProcessSupervisor/reconcile(to:)``.
//

public import AemiProcess
internal import Foundation
public import HTTPConcurrency
internal import HTTPCore
internal import HTTPServer
internal import HTTPTransport

#if canImport(Darwin)
    internal import Darwin
#elseif canImport(Glibc)
    internal import Glibc
#elseif canImport(Musl)
    internal import Musl
#endif

/// Runs and live-reloads a multi-site, multi-process ``ServiceStack``.
public actor ServiceStackRuntime {
    private struct ListenerKey: Hashable {
        let name: String
        let host: String
        let port: UInt16
    }

    private struct RunningSite {
        var spec: ServiceStack.SiteSpec
        let transport: any ServerTransport
        let server: HTTPServer<ContinuousClock>
        let serverTask: Task<Void, Never>
        var redirectTransport: (any ServerTransport)?
        var redirectServer: HTTPServer<ContinuousClock>?
        var redirectTask: Task<Void, Never>?
        var healthTargets: [ReverseProxyResponder]
        var healthTasks: [Task<Void, Never>]
    }

    /// Child process supervisor managed alongside this runtime's HTTP listeners.
    public let supervisor: ProcessSupervisor
    private var sites: [ListenerKey: RunningSite] = [:]
    private let log: @Sendable (String) -> Void
    private let taskProvider: any TaskProvider

    /// Creates a stack runtime with an optional log sink and injectable `TaskProvider`.
    public init(
        log: @escaping @Sendable (String) -> Void = { print($0) },
        taskProvider: any TaskProvider = LiveTaskProvider()
    ) {
        self.supervisor = ProcessSupervisor(log: log, taskProvider: taskProvider)
        self.log = log
        self.taskProvider = taskProvider
    }

    /// Starts or live-reloads the stack to match `stack`.
    ///
    /// - Throws if any site specification fails validation or fails to bind a new listener port.
    ///   On validation failure, the currently running stack is left completely untouched!
    public func apply(_ stack: ServiceStack) async throws {
        // 1. Validate & pre-build ALL sites BEFORE mutating any running server (transactional reload).
        var builtByKey: [ListenerKey: (ServiceStack.SiteSpec, ServiceStackBuilder.BuiltSite)] = [:]
        for spec in stack.sites {
            let built = try ServiceStackBuilder.buildSite(spec, taskProvider: taskProvider)
            builtByKey[ListenerKey(name: spec.name, host: spec.host, port: spec.port)] = (
                spec, built
            )
        }

        // 2. Reconcile managed backend processes first so new backends start coming up.
        await supervisor.reconcile(to: stack.processes.map { $0.toSupervisorSpec() })

        // 3. Shut down any listeners removed from the new stack.
        for (key, running) in sites where builtByKey[key] == nil {
            for h in running.healthTasks {
                h.cancel()
            }
            await running.server.shutdown(within: .seconds(5))
            running.serverTask.cancel()
            if let redirect = running.redirectServer {
                await redirect.shutdown(within: .seconds(2))
                running.redirectTask?.cancel()
            }
            sites.removeValue(forKey: key)
            log("ah stack: stopped site '\(running.spec.name)' on \(key.host):\(key.port)")
        }

        // 4. Hot-swap existing listeners via G4a `reloadResponder`, or bind newly added listeners.
        for (key, entry) in builtByKey {
            let (spec, built) = entry
            if var existing = sites[key] {
                let listenerChanged =
                    (existing.spec.tls != nil) != (spec.tls != nil)
                    || existing.spec.redirectHTTPPort != spec.redirectHTTPPort
                if listenerChanged {
                    for h in existing.healthTasks {
                        h.cancel()
                    }
                    await existing.server.shutdown(within: .seconds(5))
                    existing.serverTask.cancel()
                    if let redirect = existing.redirectServer {
                        await redirect.shutdown(within: .seconds(2))
                        existing.redirectTask?.cancel()
                    }
                    sites.removeValue(forKey: key)
                    try startNewSite(key: key, spec: spec, built: built)
                }
                else {
                    if let newTLS = spec.tls, newTLS != existing.spec.tls {
                        let loaded = try ServiceStackTLS.load(newTLS)
                        try await existing.server.reloadCertificate(loaded.tls)
                    }
                    existing.server.reloadResponder(built.responder)
                    for h in existing.healthTasks {
                        h.cancel()
                    }
                    existing.healthTargets = built.healthTargets
                    existing.healthTasks = startHealthTasks(
                        spec: spec,
                        targets: built.healthTargets
                    )
                    existing.spec = spec
                    sites[key] = existing
                    log("ah stack: hot-reloaded site '\(spec.name)' on \(key.host):\(key.port)")
                }
            }
            else {
                try startNewSite(key: key, spec: spec, built: built)
            }
        }
    }

    /// Returns the actual bound HTTP redirect ports keyed by site name.
    public func boundRedirectPorts() -> [String: UInt16] {
        var result: [String: UInt16] = [:]
        for (_, running) in sites {
            if let rt = running.redirectTransport {
                result[running.spec.name] = rt.boundPort
            }
        }
        return result
    }

    /// Returns the actual bound ports keyed by site name (works for both explicit ports and `port: 0`).
    public func boundPorts() -> [String: UInt16] {
        var out: [String: UInt16] = [:]
        for running in sites.values {
            let actual = running.transport.boundPort
            out[running.spec.name] = actual != 0 ? actual : running.spec.port
        }
        return out
    }

    /// Produces a live ``AdminStatusSnapshot`` of all running sites, upstream pools, and
    /// supervised child processes (Erlang Observer / `recon` analog).
    public func statusSnapshot(serviceName: String = "ah-stack") async -> AdminStatusSnapshot {
        let procStatuses = await supervisor.statuses()
            .map { s in
                AdminStatusSnapshot.ProcessSummary(
                    name: s.name,
                    index: s.index,
                    pid: s.pid,
                    running: s.running,
                    restarts: s.restarts,
                    escalated: s.escalated
                )
            }
        var siteMap: [String: [UpstreamHealthSnapshot]] = [:]
        for running in sites.values {
            let upstreams = running.healthTargets.flatMap { $0.upstreamSnapshots() }
            siteMap[running.spec.name] = upstreams
        }
        return AdminStatusSnapshot(
            service: serviceName,
            pid: getpid(),
            processes: procStatuses,
            sites: siteMap
        )
    }

    /// Gracefully drains all HTTP listeners and stops all supervised child processes.
    public func shutdown(within deadline: Duration = .seconds(5)) async {
        let all = Array(sites.values)
        sites.removeAll()
        for running in all {
            for h in running.healthTasks {
                h.cancel()
            }
            await running.server.shutdown(within: deadline)
            running.serverTask.cancel()
            if let redirect = running.redirectServer {
                await redirect.shutdown(within: deadline)
                running.redirectTask?.cancel()
            }
        }
        await supervisor.stopAll()
    }

    private func startNewSite(
        key: ListenerKey,
        spec: ServiceStack.SiteSpec,
        built: ServiceStackBuilder.BuiltSite
    ) throws {
        let transport = try ServiceStackTLS.makeTransport(
            host: spec.host,
            port: spec.port,
            tls: spec.tls,
            eventLoopCount: spec.workers,
            performanceProfile: spec.maxThroughput ? .maximumThroughput : .balanced,
            taskProvider: taskProvider
        )
        let baseLimits: HTTPLimits = spec.maxThroughput ? .maximumThroughput : .default
        let limits = baseLimits.bodyLimited(to: spec.maxBodySize)
        let policy = Self.parseHandlerExecution(spec.handlerExecution)
        let server = HTTPServer(
            transport: transport,
            responder: built.responder,
            limits: limits,
            handlerExecution: policy,
            taskProvider: taskProvider
        )
        let siteName = spec.name
        let logger = log
        let serverTask = taskProvider.task(role: .observation) {
            do {
                try await server.run()
            }
            catch {
                logger("ah stack: site '\(siteName)' listener exited: \(error)")
            }
        }
        var redirectTransport: (any ServerTransport)?
        var redirectServer: HTTPServer<ContinuousClock>?
        var redirectTask: Task<Void, Never>?
        if let redirectPort = spec.redirectHTTPPort, spec.tls != nil {
            let rt = try ServiceStackTLS.makeTransport(
                host: spec.host,
                port: redirectPort,
                tls: nil,
                taskProvider: taskProvider
            )
            let targetTransport = transport
            let configuredPort = spec.port
            let rs = HTTPServer(
                transport: rt,
                responder: HTTPSRedirectResponder {
                    let bound = targetTransport.boundPort
                    return bound != 0 ? bound : configuredPort
                },
                limits: .default,
                taskProvider: taskProvider
            )
            let rTask = taskProvider.task {
                _ = try? await rs.run()
            }
            redirectTransport = rt
            redirectServer = rs
            redirectTask = rTask
            log(
                "ah stack: redirecting http://\(spec.host):\(redirectPort) -> https://\(spec.host):\(spec.port)"
            )
        }
        let healthTasks = startHealthTasks(spec: spec, targets: built.healthTargets)
        sites[key] = RunningSite(
            spec: spec,
            transport: transport,
            server: server,
            serverTask: serverTask,
            redirectTransport: redirectTransport,
            redirectServer: redirectServer,
            redirectTask: redirectTask,
            healthTargets: built.healthTargets,
            healthTasks: healthTasks
        )
        let scheme = spec.tls != nil ? "https" : "http"
        log("ah stack: listening site '\(spec.name)' on \(scheme)://\(spec.host):\(spec.port)")
    }

    private func startHealthTasks(
        spec: ServiceStack.SiteSpec,
        targets: [ReverseProxyResponder]
    ) -> [Task<Void, Never>] {
        guard let health = spec.health, !targets.isEmpty else {
            return []
        }
        let check = ActiveHealthCheck(
            path: health.path,
            interval: .seconds(max(1, health.intervalSeconds)),
            timeout: .seconds(max(1, health.timeoutSeconds))
        )
        return targets.map { proxy in
            taskProvider.task(role: .observation) { await proxy.runHealthChecks(check) }
        }
    }

    private static func parseHandlerExecution(_ raw: String?) -> HandlerExecutionPolicy {
        switch raw?.lowercased() {
            case "concurrent":
                return .concurrent
            case "adaptive":
                return .adaptive(threshold: .milliseconds(1))
            default:
                return .inline
        }
    }
}
