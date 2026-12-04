//
//  ProcessSupervisor.swift
//  HTTPProxy
//
//  Multi-process lifecycle supervisor for ``ServiceStack/ProcessSpec`` backends:
//  - Spawns `instances` replicas per spec (injecting optional `portEnvVar = basePort + replicaIndex`
//    and `AH_INSTANCE_INDEX` / `AH_PROCESS_NAME` so a single definition scales horizontally across
//    multiple worker processes).
//  - Exponential-backoff crash auto-restart that resets once a child stays healthy.
//  - Live config diff reconciliation (`reconcile(to:)`): starts new specs, gracefully stops removed
//    specs, and performs rolling restarts for changed specs while leaving unchanged processes running.
//  - Graceful `SIGTERM` -> grace deadline -> `SIGKILL` shutdown of every managed child on exit.
//

internal import Foundation
internal import Synchronization

#if canImport(Darwin)
    import Darwin
#elseif canImport(Glibc)
    import Glibc
#endif

/// Supervises a set of child backend processes declared in a ``ServiceStack``.
public actor ProcessSupervisor {
    /// Snapshot of one managed replica's state.
    public struct InstanceStatus: Sendable, Equatable {
        /// Logical process group name from `ServiceStack.ProcessSpec`.
        public let name: String
        /// Zero-based replica index (`0 ..< instances`).
        public let index: Int
        /// OS process identifier when currently running, else `nil`.
        public let pid: Int32?
        /// Whether the replica is currently alive.
        public let running: Bool
        /// Cumulative crash-restart count for this replica.
        public let restarts: Int
    }

    private struct ManagedGroup {
        var spec: ServiceStack.ProcessSpec
        var tasks: [Task<Void, Never>]
        var activeProcesses: [Int: Process]
        var restartCounts: [Int: Int]
    }

    private var groups: [String: ManagedGroup] = [:]
    private var stopping = false
    private let log: @Sendable (String) -> Void

    /// Creates a process supervisor with an optional log sink.
    public init(log: @escaping @Sendable (String) -> Void = { print($0) }) {
        self.log = log
    }

    /// Reconciles running process groups to match `specs`.
    /// - Unchanged specs stay untouched (zero-downtime reload).
    /// - Removed or modified specs are gracefully terminated (`SIGTERM` -> grace -> `SIGKILL`).
    /// - New or modified specs are started with `spec.instances` supervised replicas.
    public func reconcile(to specs: [ServiceStack.ProcessSpec]) async {
        stopping = false
        let desiredByName = Dictionary(uniqueKeysWithValues: specs.map { ($0.name, $0) })

        // Stop removed or changed groups first.
        for (name, group) in groups where desiredByName[name] != group.spec {
            await stopGroup(named: name)
        }
        // Start new or changed groups.
        for spec in specs where groups[spec.name] == nil {
            startGroup(spec)
        }
    }

    /// Returns the current live status of every supervised process replica.
    public func statuses() -> [InstanceStatus] {
        var out: [InstanceStatus] = []
        for name in groups.keys.sorted() {
            guard let group = groups[name] else {
                continue
            }
            for idx in 0 ..< group.spec.instances {
                let proc = group.activeProcesses[idx]
                let running = proc?.isRunning ?? false
                out.append(
                    InstanceStatus(
                        name: name,
                        index: idx,
                        pid: running ? proc?.processIdentifier : nil,
                        running: running,
                        restarts: group.restartCounts[idx] ?? 0
                    )
                )
            }
        }
        return out
    }

    /// Gracefully stops all supervised child processes (`SIGTERM`, grace period, then `SIGKILL`).
    public func stopAll() async {
        stopping = true
        let names = Array(groups.keys)
        for name in names {
            await stopGroup(named: name)
        }
    }

    private func startGroup(_ spec: ServiceStack.ProcessSpec) {
        var tasks: [Task<Void, Never>] = []
        for idx in 0 ..< spec.instances {
            let task = Task<Void, Never> { [weak self] in
                await self?.superviseLoop(spec: spec, index: idx)
            }
            tasks.append(task)
        }
        groups[spec.name] = ManagedGroup(
            spec: spec,
            tasks: tasks,
            activeProcesses: [:],
            restartCounts: [:]
        )
    }

    private func stopGroup(named name: String) async {
        guard let group = groups.removeValue(forKey: name) else {
            return
        }
        for task in group.tasks {
            task.cancel()
        }
        let running = group.activeProcesses.values.filter(\.isRunning)
        for proc in running {
            proc.terminate()
        }
        let graceNanos = UInt64(max(0.1, group.spec.shutdownGraceSeconds) * 1_000_000_000)
        let deadline = ContinuousClock.now.advanced(by: .nanoseconds(Int64(graceNanos)))
        while ContinuousClock.now < deadline {
            if running.allSatisfy({ !$0.isRunning }) {
                break
            }
            try? await Task.sleep(for: .milliseconds(50))
        }
        for proc in running where proc.isRunning {
            _ = kill(proc.processIdentifier, SIGKILL)
        }
        for task in group.tasks {
            await task.value
        }
    }

    private func superviseLoop(spec: ServiceStack.ProcessSpec, index: Int) async {
        var backoff = max(0.1, spec.restartBackoffSeconds)
        let maxBackoff = max(backoff, spec.maxRestartBackoffSeconds)
        while !Task.isCancelled, !stopping {
            let startTime = ContinuousClock.now
            let proc = makeProcess(spec: spec, index: index)
            do {
                try proc.run()
                recordActive(proc, name: spec.name, index: index)
                log("ah supervisor: started \(spec.name)[\(index)] pid=\(proc.processIdentifier)")
                let status = await waitForExit(proc)
                clearActive(name: spec.name, index: index)
                if Task.isCancelled || stopping {
                    break
                }
                let uptime = ContinuousClock.now - startTime
                if uptime > .seconds(10) {
                    backoff = max(0.1, spec.restartBackoffSeconds)
                }
                incrementRestart(name: spec.name, index: index)
                let delay = String(format: "%.1f", backoff)
                log(
                    "ah supervisor: \(spec.name)[\(index)] exited (\(status)); restarting in \(delay)s"
                )
            }
            catch {
                clearActive(name: spec.name, index: index)
                if Task.isCancelled || stopping {
                    break
                }
                incrementRestart(name: spec.name, index: index)
                log("ah supervisor: failed to launch \(spec.name)[\(index)]: \(error)")
            }
            try? await Task.sleep(for: .milliseconds(Int(backoff * 1_000)))
            backoff = min(maxBackoff, backoff * 2)
        }
    }

    private func makeProcess(spec: ServiceStack.ProcessSpec, index: Int) -> Process {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: spec.executable)
        proc.arguments = spec.arguments
        if let dir = spec.workingDirectory {
            proc.currentDirectoryURL = URL(fileURLWithPath: dir, isDirectory: true)
        }
        var env = ProcessInfo.processInfo.environment
        if let extra = spec.environment {
            for (k, v) in extra {
                env[k] = v
            }
        }
        env["AH_PROCESS_NAME"] = spec.name
        env["AH_INSTANCE_INDEX"] = "\(index)"
        if let portVar = spec.portEnvVar, let base = spec.basePort {
            let assigned = Int(base) + index
            env[portVar] = "\(assigned)"
        }
        proc.environment = env
        return proc
    }

    private func recordActive(_ proc: Process, name: String, index: Int) {
        groups[name]?.activeProcesses[index] = proc
    }

    private func clearActive(name: String, index: Int) {
        groups[name]?.activeProcesses.removeValue(forKey: index)
    }

    private func incrementRestart(name: String, index: Int) {
        groups[name]?.restartCounts[index, default: 0] += 1
    }

    nonisolated private func waitForExit(_ proc: Process) async -> Int32 {
        await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                let resumed = Mutex(false)
                let finish: @Sendable (Int32) -> Void = { code in
                    let first = resumed.withLock { done -> Bool in
                        if done {
                            return false
                        }
                        done = true
                        return true
                    }
                    if first {
                        continuation.resume(returning: code)
                    }
                }
                proc.terminationHandler = { finished in
                    finish(finished.terminationStatus)
                }
                if !proc.isRunning {
                    finish(proc.terminationStatus)
                }
            }
        } onCancel: {
            if proc.isRunning {
                proc.terminate()
            }
        }
    }
}
