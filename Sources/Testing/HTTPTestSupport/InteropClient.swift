//
//  InteropClient.swift
//  HTTPTestSupport
//
//  The interactive child-process driver of the interop matrix (`s_client` under a PTY):
//  write lines in, await substrings out, one accumulated transcript. See `InteropTools`
//  for why the PTY exists.
//

internal import Foundation
internal import Synchronization

#if canImport(Darwin)
    internal import Darwin
#elseif canImport(Glibc)
    internal import Glibc
#elseif canImport(Musl)
    internal import Musl
#endif

// SAFETY: `process` and `input` are initialized once in `init` and only signaled/written after;
// `collected` is synchronized by a `Mutex`.
/// An interactive child process (the `s_client` driver): write lines in, await
/// substrings out, one accumulated transcript.
public final class InteropClient: @unchecked Sendable {
    private let process = Process()
    private let input = Pipe()
    private let collected = Mutex<String>("")

    /// Ignores SIGPIPE once per process: a write to a child that already exited must fail that
    /// write, not kill the test process and every scenario after it (it did, 2026-12-07).
    private static let ignoreBrokenPipes: Void = {
        _ = signal(SIGPIPE, SIG_IGN)
    }()

    /// Starts `executable` with `arguments`, its stdin a pipe and both output streams collected.
    public init(_ executable: String, _ arguments: [String]) throws {
        Self.ignoreBrokenPipes
        // Under a PTY (via `script`), because `s_client` writes RECEIVED application
        // data to stdout, which libc block-buffers on a pipe — the echoed octets would
        // sit in the child's buffer forever. A PTY makes it line-buffered. The PTY also
        // locally echoes what WE type, which is why the echo scenarios await a
        // server-prefixed spelling rather than the raw probe.
        #if canImport(Darwin)
            process.executableURL = URL(fileURLWithPath: "/usr/bin/script")
            process.arguments = ["-q", "/dev/null", executable] + arguments
        #else
            process.executableURL = URL(fileURLWithPath: "/usr/bin/script")
            process.arguments = [
                "-qefc", ([executable] + arguments).joined(separator: " "), "/dev/null"
            ]
        #endif
        let output = Pipe()
        process.standardOutput = output
        process.standardError = output
        process.standardInput = input
        // `Mutex` is ~Copyable, so the handler reaches it through `self` (weakly — the
        // handler is cleared in `terminate()`, and a torn-down client drops the bytes).
        output.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let data = handle.availableData
            guard !data.isEmpty, let self else {
                return
            }
            let text = String(decoding: data, as: Unicode.UTF8.self)
            collected.withLock { $0 += text }
        }
        try process.run()
    }

    deinit {
        // `terminate()` is the tests' teardown; a leaked child dies with the runner.
    }

    /// Writes `text` to the child's stdin.
    public func send(_ text: String) {
        // The throwing write: the legacy `write(_:)` raises an Objective-C exception on EPIPE.
        try? input.fileHandleForWriting.write(contentsOf: Data(text.utf8))
    }

    /// Polls the transcript for `needle` until it appears or `seconds` elapse.
    public func awaitOutput(containing needle: String, seconds: Int) -> Bool {
        let deadline = Date().addingTimeInterval(TimeInterval(seconds))
        while Date() < deadline {
            if collected.withLock({ $0.contains(needle) }) {
                return true
            }
            usleep(50_000)
        }
        return false
    }

    /// Everything the child has said so far, both streams interleaved.
    public func transcript() -> String {
        collected.withLock(\.self)
    }

    /// Closes stdin and terminates the child.
    public func terminate() {
        try? input.fileHandleForWriting.close()
        if process.isRunning {
            process.terminate()
        }
    }
}
