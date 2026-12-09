//
//  QUICGoPeer.swift
//  HTTPTestSupport
//
//  The quic-go peer of the QUIC interop tests (`Tests/Interop/quicgo`): built once per test
//  process with the Go toolchain, then run as an HTTP/3 client against our server, or as an HTTP/3
//  server for our client. Tests skip when Go or the module cache is missing, so a machine without
//  them runs the rest of the suite.
//

internal import Foundation
internal import Synchronization

/// Builds and runs the quic-go interop peer.
public enum QUICGoPeer {
    /// What the peer's client mode reports after its requests.
    public struct ClientReport: Decodable, Sendable {
        /// How many requests got a 200 response.
        public let ok: Int
        /// Why the others failed.
        public let errors: [String]
        /// The protocol of the last response, `HTTP/3.0` when all went well.
        public let proto: String
        /// The TLS key-exchange group of the last response, as Go names it.
        public let group: String
        /// The body of the last response.
        public let body: String
    }

    /// The built peer, or nil when Go is missing or the build failed.
    public static let executable: String? = build()

    private static let reason = Mutex<String>("")

    /// Why ``executable`` is nil, for the skip message.
    public static var unavailableReason: String { reason.withLock(\.self) }

    private static func build() -> String? {
        guard let go = InteropTools.which("go") else {
            reason.withLock { $0 = "no Go toolchain" }
            return nil
        }
        let source = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()  // HTTPTestSupport
            .deletingLastPathComponent()  // Testing
            .deletingLastPathComponent()  // Sources
            .deletingLastPathComponent()  // package root
            .appendingPathComponent("Tests/Interop/quicgo")
        let output = FileManager.default.temporaryDirectory
            .appendingPathComponent("aemihttp-quicgo-\(ProcessInfo.processInfo.processIdentifier)")
        let log =
            (try? InteropTools.run(
                go,
                ["-C", source.path, "build", "-o", output.path, "."],
                timeout: 300
            )) ?? "go build did not run"
        guard FileManager.default.isExecutableFile(atPath: output.path) else {
            reason.withLock { $0 = "go build failed: \(log.suffix(500))" }
            return nil
        }
        return output.path
    }

    /// Runs `count` HTTP/3 GETs of `url` with quic-go, trusting `certificateDER`.
    public static func get(
        _ url: String,
        trusting certificateDER: [UInt8],
        count: Int
    ) throws -> ClientReport {
        guard let executable else {
            throw PeerError.unavailable
        }
        let pem = FileManager.default.temporaryDirectory
            .appendingPathComponent("quicgo-ca-\(UUID().uuidString).pem")
        try Data(pemCertificate(certificateDER).utf8).write(to: pem)
        defer { try? FileManager.default.removeItem(at: pem) }
        let output = try InteropTools.run(
            executable,
            ["client", "-url", url, "-ca", pem.path, "-n", "\(count)"],
            timeout: 60
        )
        guard let line = output.split(separator: "\n").last(where: { $0.hasPrefix("{") }),
            let report = try? JSONDecoder().decode(ClientReport.self, from: Data(line.utf8))
        else {
            throw PeerError.unreadable(output)
        }
        return report
    }

    /// A running quic-go HTTP/3 server on loopback.
    public final class Server: @unchecked Sendable {
        // SAFETY: `process` and `input` are set once at init and only read after; Foundation's
        // `Process` and `FileHandle` are safe to signal and close from any thread.
        private let process = Process()
        private let input = Pipe()
        /// The UDP port it listens on.
        public let port: UInt16
        /// Its self-signed certificate, for a client to pin.
        public let certificateDER: [UInt8]

        /// Starts the server and waits until it reports its port and certificate.
        public init() throws {
            guard let executable = QUICGoPeer.executable else {
                throw PeerError.unavailable
            }
            let output = Pipe()
            process.executableURL = URL(fileURLWithPath: executable)
            process.arguments = ["server"]
            process.standardInput = input
            process.standardOutput = output
            try process.run()
            var port: UInt16?
            var certificate: [UInt8]?
            var buffered = ""
            let reader = output.fileHandleForReading
            while port == nil || certificate == nil {
                let chunk = reader.availableData
                guard !chunk.isEmpty else {
                    process.terminate()
                    throw PeerError.unreadable(buffered)
                }
                buffered += String(decoding: chunk, as: Unicode.UTF8.self)
                for line in buffered.split(separator: "\n") {
                    if line.hasPrefix("PORT ") { port = UInt16(line.dropFirst(5)) }
                    if line.hasPrefix("CERT ") {
                        certificate = Data(base64Encoded: String(line.dropFirst(5))).map(Array.init)
                    }
                }
            }
            self.port = port ?? 0
            self.certificateDER = certificate ?? []
        }

        /// Stops the server: closing its standard input ends it.
        public func stop() {
            try? input.fileHandleForWriting.close()
            process.waitUntilExit()
        }

        deinit {
            if process.isRunning { process.terminate() }
        }
    }

    /// Why the peer could not be used.
    public enum PeerError: Error, CustomStringConvertible {
        case unavailable
        case unreadable(String)

        /// What went wrong, with the peer's output when there is some.
        public var description: String {
            switch self {
                case .unavailable:
                    "quic-go peer unavailable: \(QUICGoPeer.unavailableReason)"
                case .unreadable(let output):
                    "unreadable quic-go output: \(output.suffix(1_000))"
            }
        }
    }

    /// `der` as a PEM certificate.
    public static func pemCertificate(_ der: [UInt8]) -> String {
        let base64 = Data(der)
            .base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        return "-----BEGIN CERTIFICATE-----\n\(base64)\n-----END CERTIFICATE-----\n"
    }
}
