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
internal import HTTPCore
internal import HTTPServer
internal import HTTPTransport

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
        var healthTasks: [Task<Void, Never>]
    }

    /// Child process supervisor managed alongside this runtime's HTTP listeners.
    public let supervisor: ProcessSupervisor
    private var sites: [ListenerKey: RunningSite] = [:]
    private let log: @Sendable (String) -> Void

    /// Creates a stack runtime with an optional log sink.
    public init(log: @escaping @Sendable (String) -> Void = { print($0) }) {
        self.supervisor = ProcessSupervisor(log: log)
        self.log = log
    }

    /// Starts or live-reloads the stack to match `stack`.
    ///
    /// - Throws if any site specification fails validation or fails to bind a new listener port.
    ///   On validation failure, the currently running stack is left completely untouched!
    public func apply(_ stack: ServiceStack) async throws {
        // 1. Validate & pre-build ALL sites BEFORE mutating any running server (transactional reload).
        var builtByKey: [ListenerKey: (ServiceStack.SiteSpec, ServiceStackBuilder.BuiltSite)] = [:]
        for spec in stack.sites {
            let built = try ServiceStackBuilder.buildSite(spec)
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
            sites.removeValue(forKey: key)
            log("ah stack: stopped site '\(running.spec.name)' on \(key.host):\(key.port)")
        }

        // 4. Hot-swap existing listeners via G4a `reloadResponder`, or bind newly added listeners.
        for (key, entry) in builtByKey {
            let (spec, built) = entry
            if var existing = sites[key] {
                existing.server.reloadResponder(built.responder)
                for h in existing.healthTasks {
                    h.cancel()
                }
                existing.healthTasks = startHealthTasks(spec: spec, targets: built.healthTargets)
                existing.spec = spec
                sites[key] = existing
                log("ah stack: hot-reloaded site '\(spec.name)' on \(key.host):\(key.port)")
            }
            else {
                try startNewSite(key: key, spec: spec, built: built)
            }
        }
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
        }
        await supervisor.stopAll()
    }

    private func startNewSite(
        key: ListenerKey,
        spec: ServiceStack.SiteSpec,
        built: ServiceStackBuilder.BuiltSite
    ) throws {
        #if canImport(Darwin)
            let backbone = TransportBackbone.posixKqueue
        #else
            let backbone = TransportBackbone.posixEpoll
        #endif
        let transport = try TransportFactory.make(
            TransportConfiguration(
                host: spec.host,
                port: spec.port,
                backbone: backbone,
                eventLoopCount: spec.workers,
                performanceProfile: spec.maxThroughput ? .maximumThroughput : .balanced
            )
        )
        let limits: HTTPLimits = spec.maxThroughput ? .maximumThroughput : .default
        let server = HTTPServer(transport: transport, responder: built.responder, limits: limits)
        let siteName = spec.name
        let logger = log
        let serverTask = Task {
            do {
                try await server.run()
            }
            catch {
                logger("ah stack: site '\(siteName)' listener exited: \(error)")
            }
        }
        let healthTasks = startHealthTasks(spec: spec, targets: built.healthTargets)
        sites[key] = RunningSite(
            spec: spec,
            transport: transport,
            server: server,
            serverTask: serverTask,
            healthTasks: healthTasks
        )
        log("ah stack: listening site '\(spec.name)' on http://\(spec.host):\(spec.port)")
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
            Task { await proxy.runHealthChecks(check) }
        }
    }
}
