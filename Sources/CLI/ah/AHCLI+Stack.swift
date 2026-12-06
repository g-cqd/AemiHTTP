//
//  AHCLI+Stack.swift
//  ah
//
//  Runs `ah stack <stack.json>` with transactional hot reload on `SIGHUP` or config-file
//  modifications (via `AemiIO.FileWatcher` on macOS and polling on Linux), plus graceful `SIGINT` /
//  `SIGTERM` drain of every listener and supervised child process.
//

internal import AemiIO
internal import Dispatch
internal import Foundation
internal import HTTPProxy

/// Thread-safe holder for a `DispatchSourceSignal` so cancellation closures stay Swift 6 `Sendable`
/// on Linux (`DispatchSourceSignal` is not marked `Sendable` in `swift-corelibs-libdispatch`).
// SAFETY: the only state is an immutable reference to a dispatch source, and libdispatch makes
// `cancel()` safe to call from any thread and more than once; nothing else is reachable.
private final class SignalSourceBox: @unchecked Sendable {
    private let source: any DispatchSourceSignal

    init(_ source: any DispatchSourceSignal) {
        self.source = source
    }

    deinit {
        source.cancel()
    }

    func cancel() {
        source.cancel()
    }
}

extension AHCLI {
    static func runStack(_ config: CLIOptions.StackConfig) async throws {
        let initial = try ServiceStack.load(fromFile: config.configPath)
        for site in initial.sites {
            _ = try ServiceStackBuilder.buildSite(site)
        }
        if config.validateOnly {
            print(
                "ah stack: valid (\(initial.sites.count) site(s), \(initial.processes.count) process group(s))"
            )
            return
        }

        let runtime = ServiceStackRuntime()
        try await runtime.apply(initial)

        let adminPlane: AdminControlPlane? = try config.adminSocketPath.map { path in
            try AdminControlPlane(
                socketPath: path,
                statusProvider: { await runtime.statusSnapshot() },
                onReload: {
                    let updated = try ServiceStack.load(fromFile: config.configPath)
                    try await runtime.apply(updated)
                },
                onDrain: {
                    await runtime.shutdown(within: .seconds(5))
                }
            )
        }
        let adminTask: Task<Void, Never>? = adminPlane.map { plane in
            Task { try? await plane.run() }
        }

        let reloadStream = makeReloadSignalStream(
            configPath: config.configPath,
            watch: config.watch
        )
        let stopStream = makeShutdownSignalStream()

        await withTaskGroup(of: Void.self) { group in
            group.addTask {
                for await trigger in reloadStream {
                    do {
                        let updated = try ServiceStack.load(fromFile: config.configPath)
                        try await runtime.apply(updated)
                        print("ah stack: reloaded from \(config.configPath) (\(trigger))")
                    }
                    catch {
                        let msg =
                            "ah stack: reload failed (\(trigger)), keeping active config: \(error)\n"
                        FileHandle.standardError.write(Data(msg.utf8))
                    }
                }
            }
            for await sig in stopStream {
                print("ah stack: received \(sig), draining listeners and stopping child processes…")
                break
            }
            group.cancelAll()
        }
        await adminPlane?.shutdown(within: .seconds(1))
        adminTask?.cancel()
        await runtime.shutdown(within: .seconds(5))
    }

    static func runInspect(_ config: CLIOptions.InspectConfig) throws {
        let method = config.action == "status" ? "GET" : "POST"
        let text = try AdminControlPlane.sendRequest(
            socketPath: config.socketPath,
            method: method,
            path: "/admin/v1/\(config.action)"
        )
        if let bodyRange = text.range(of: "\r\n\r\n") {
            print(text[bodyRange.upperBound...])
        }
        else {
            print(text)
        }
    }

    private static func makeReloadSignalStream(
        configPath: String, watch: Bool
    ) -> AsyncStream<String> {
        AsyncStream { continuation in
            signal(SIGHUP, SIG_IGN)
            let hupSource = DispatchSource.makeSignalSource(signal: SIGHUP, queue: .global())
            hupSource.setEventHandler {
                continuation.yield("SIGHUP")
            }
            hupSource.resume()
            let hupBox = SignalSourceBox(hupSource)

            let watchTask: Task<Void, Never>? =
                watch
                ? Task {
                    #if os(macOS)
                        let watcher = FileWatcher(latency: 0.15)
                        await watcher.watchFile(configPath)
                        for await event in watcher.events {
                            if case .fileChanged = event {
                                continuation.yield("file-watch")
                            }
                        }
                    #else
                        var lastMTime = fileMTime(configPath)
                        while !Task.isCancelled {
                            try? await Task.sleep(for: .seconds(1))
                            let cur = fileMTime(configPath)
                            if cur != lastMTime, cur != nil {
                                lastMTime = cur
                                continuation.yield("file-poll")
                            }
                        }
                    #endif
                }
                : nil

            continuation.onTermination = { _ in
                hupBox.cancel()
                watchTask?.cancel()
            }
        }
    }

    private static func makeShutdownSignalStream() -> AsyncStream<String> {
        AsyncStream { continuation in
            signal(SIGINT, SIG_IGN)
            signal(SIGTERM, SIG_IGN)
            let intSource = DispatchSource.makeSignalSource(signal: SIGINT, queue: .global())
            let termSource = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .global())
            intSource.setEventHandler { continuation.yield("SIGINT") }
            termSource.setEventHandler { continuation.yield("SIGTERM") }
            intSource.resume()
            termSource.resume()
            let intBox = SignalSourceBox(intSource)
            let termBox = SignalSourceBox(termSource)
            continuation.onTermination = { _ in
                intBox.cancel()
                termBox.cancel()
            }
        }
    }

    static func runPreforkSupervisor(workerCount: Int, arguments: [String]) async {
        let executable = CommandLine.arguments.first ?? "/usr/bin/env"
        let resolvedExecutable =
            executable.hasPrefix("/")
            ? executable
            : URL(fileURLWithPath: executable).standardizedFileURL.path
        let supervisor = PreforkWorkerSupervisor(
            executablePath: resolvedExecutable,
            arguments: arguments,
            workerCount: workerCount
        )
        await supervisor.start()
        print(
            "ah supervisor: managing \(workerCount) isolated worker processes (send SIGUSR2 for rolling reload)"
        )

        let usr2Stream = makeRollingSignalStream()
        let stopStream = makeShutdownSignalStream()
        await withTaskGroup(of: Void.self) { group in
            group.addTask {
                for await _ in usr2Stream {
                    print("ah supervisor: SIGUSR2 received — rolling worker replacement…")
                    await supervisor.rollingReload()
                    print("ah supervisor: rolling replacement complete")
                }
            }
            for await sig in stopStream {
                print("ah supervisor: received \(sig), draining workers…")
                break
            }
            group.cancelAll()
        }
        await supervisor.stopAll()
    }

    private static func makeRollingSignalStream() -> AsyncStream<Void> {
        AsyncStream { continuation in
            signal(SIGUSR2, SIG_IGN)
            let source = DispatchSource.makeSignalSource(signal: SIGUSR2, queue: .global())
            source.setEventHandler { continuation.yield(()) }
            source.resume()
            let box = SignalSourceBox(source)
            continuation.onTermination = { _ in box.cancel() }
        }
    }

    private static func fileMTime(_ path: String) -> Date? {
        (try? FileManager.default.attributesOfItem(atPath: path)[.modificationDate]) as? Date
    }
}
