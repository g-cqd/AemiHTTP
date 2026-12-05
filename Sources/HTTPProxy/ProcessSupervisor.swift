//
//  ProcessSupervisor.swift
//  HTTPProxy
//
//  Re-exports ``AemiProcess/ProcessSupervisor`` (backed by `swiftlang/swift-subprocess` +
//  ``AemiProcess/ProcessTable`` with POSIX session isolation, scrubbed environments, and orphan
//  grandchild reaping) and maps ``ServiceStack/ProcessSpec`` into ``AemiProcess/ProcessSupervisor/Spec``.
//

public import AemiProcess
internal import AemiRuntime

/// Typealias exposing ``AemiProcess/ProcessSupervisor`` directly from `HTTPProxy`.
public typealias ProcessSupervisor = AemiProcess.ProcessSupervisor

extension ServiceStack.ProcessSpec {
    /// Converts this declarative stack process specification into an ``AemiProcess/ProcessSupervisor/Spec``.
    public func toSupervisorSpec() -> ProcessSupervisor.Spec {
        let policy: ProcessSupervisor.EnvironmentPolicy =
            switch environmentPolicy?.lowercased() {
                case "inherit":
                    .inherit
                default:
                    if let allow = allowedEnvironmentKeys, !allow.isEmpty {
                        .scrubbedAdding(Set(allow))
                    }
                    else {
                        .scrubbed
                    }
            }
        return ProcessSupervisor.Spec(
            name: name,
            executable: executable,
            arguments: arguments,
            workingDirectory: workingDirectory,
            environment: environment ?? [:],
            environmentPolicy: policy,
            instances: instances,
            portEnvVar: portEnvVar,
            basePort: basePort,
            restartBackoffSeconds: restartBackoffSeconds,
            maxRestartBackoffSeconds: maxRestartBackoffSeconds,
            shutdownGraceSeconds: shutdownGraceSeconds,
            restartIntensity: maxRestarts.map {
                RestartIntensity(
                    maxRestarts: $0,
                    window: .seconds(restartWindowSeconds ?? 60)
                )
            }
        )
    }
}
