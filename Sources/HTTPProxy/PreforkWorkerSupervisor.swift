//
//  PreforkWorkerSupervisor.swift
//  HTTPProxy
//
//  Production crash-isolated multi-process prefork supervisor built on `AemiProcess.ProcessSupervisor`
//  and `AemiRuntime.RestartIntensity` (Joe Armstrong, KTH 2003).
//
//  Spawns `workerCount` isolated OS replicas of the current executable with `SO_REUSEPORT` enabled
//  and a marker environment variable (`AH_PREFORK_WORKER=1`). Because each worker runs in its own
//  OS address space and POSIX session, an uncatchable Swift trap, C-library crash, or OOM takes down
//  only that worker while the supervisor respawns it under an OTP sliding-window restart budget —
//  and `rollingReload()` replaces all workers cleanly without dropping traffic.
//

public import AemiProcess
public import AemiRuntime
internal import Foundation

/// Multi-process crash-isolating supervisor for `ah` prefork workers.
public actor PreforkWorkerSupervisor {
    /// Environment variable marking a child replica as a prefork worker (never re-enter supervisor).
    public static let workerEnvVar = "AH_PREFORK_WORKER"

    /// Whether the current process is already running as a supervised prefork worker.
    public static var isWorkerProcess: Bool {
        ProcessInfo.processInfo.environment[workerEnvVar] == "1"
    }

    private let executablePath: String
    private let arguments: [String]
    private let workerCount: Int
    private let intensity: RestartIntensity
    private let supervisor: ProcessSupervisor
    private var generation: Int = 0

    /// Creates a prefork supervisor targeting `executablePath` with `arguments`.
    public init(
        executablePath: String,
        arguments: [String],
        workerCount: Int,
        intensity: RestartIntensity = RestartIntensity(maxRestarts: 5, window: .seconds(30)),
        log: @escaping @Sendable (String) -> Void = { print($0) },
        taskProvider: any TaskProvider = LiveTaskProvider(),
        onEscalation: (@Sendable (String, RestartIntensity) async -> Void)? = nil
    ) {
        self.executablePath = executablePath
        self.arguments = arguments
        self.workerCount = max(1, workerCount)
        self.intensity = intensity
        self.supervisor = ProcessSupervisor(
            log: log,
            taskProvider: taskProvider,
            onEscalation: onEscalation
        )
    }

    /// Starts the initial worker generation.
    public func start() async {
        generation = 1
        await supervisor.reconcile(to: [makeSpec(generation: generation)])
    }

    /// Triggers a zero-downtime rolling worker replacement (for example, on `SIGUSR2`).
    public func rollingReload(
        readinessCheck: (@Sendable (ProcessSupervisor.Spec) async -> Bool)? = nil
    ) async {
        generation &+= 1
        await supervisor.reconcile(
            to: [makeSpec(generation: generation)],
            readinessCheck: readinessCheck
        )
    }

    /// Live status snapshot of every worker replica.
    public func statuses() async -> [ProcessSupervisor.InstanceStatus] {
        await supervisor.statuses()
    }

    /// Gracefully drains and session-reaps all worker replicas.
    public func stopAll() async {
        await supervisor.stopAll()
    }

    private func makeSpec(generation: Int) -> ProcessSupervisor.Spec {
        ProcessSupervisor.Spec(
            name: "ah-prefork-worker",
            executable: executablePath,
            arguments: arguments,
            environment: [
                Self.workerEnvVar: "1",
                "AH_PREFORK_GENERATION": "\(generation)"
            ],
            environmentPolicy: .inherit,
            instances: workerCount,
            restartBackoffSeconds: 0.25,
            maxRestartBackoffSeconds: 10,
            shutdownGraceSeconds: 5,
            io: .inherit,
            restartIntensity: intensity
        )
    }
}
