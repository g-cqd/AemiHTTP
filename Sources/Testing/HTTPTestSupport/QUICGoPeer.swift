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

    // SAFETY: `process` and `input` are set once at init and only read after; Foundation's
    // `Process` and `FileHandle` are safe to signal and close from any thread.
    /// A running quic-go HTTP/3 server on loopback.
    public final class Server: @unchecked Sendable {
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

    /// A header pair exchanged with the Go differential oracle (`quicgo diff`).
    public struct DiffHeader: Codable, Sendable, Equatable {
        /// Header name.
        public let name: String
        /// Header value.
        public let value: String

        /// Creates a header pair.
        public init(name: String, value: String) {
            self.name = name
            self.value = value
        }
    }

    /// One differential oracle input batch.
    public struct DiffRequest: Encodable, Sendable {
        /// Operation name (`hpack-decode`, `hpack-encode`, `hpack-decode-independent`,
        /// `qpack-decode`, `qpack-encode`, `huffman-encode`, `huffman-decode`).
        public let op: String
        /// Base64-encoded wire blocks (for decode ops).
        public let blocks: [String]?
        /// Header lists (for encode ops).
        public let lists: [[DiffHeader]]?
        /// Base64 raw inputs (for Huffman, QUIC varint, or HTTP/2 frame ops).
        public let inputs: [String]?
        /// Integer values (for `quicvarint-encode`).
        public let values: [UInt64]?
        /// Optional dynamic table size limit.
        public let maxSize: UInt32?

        /// Creates a differential request.
        public init(
            op: String,
            blocks: [[UInt8]]? = nil,
            lists: [[DiffHeader]]? = nil,
            inputs: [[UInt8]]? = nil,
            values: [UInt64]? = nil,
            maxSize: UInt32? = nil
        ) {
            self.op = op
            self.blocks = blocks?.map { Data($0).base64EncodedString() }
            self.lists = lists
            self.inputs = inputs?.map { Data($0).base64EncodedString() }
            self.values = values
            self.maxSize = maxSize
        }
    }

    /// One decoded HTTP/2 frame header returned by `h2-frame-decode`.
    public struct DiffH2Frame: Decodable, Sendable, Equatable {
        /// Raw RFC 9113 frame type byte.
        public let type: UInt8
        /// Raw RFC 9113 flags byte.
        public let flags: UInt8
        /// 31-bit stream identifier.
        public let streamID: UInt32
        /// 24-bit payload length.
        public let length: UInt32

        /// Creates a frame header summary.
        public init(type: UInt8, flags: UInt8, streamID: UInt32, length: UInt32) {
            self.type = type
            self.flags = flags
            self.streamID = streamID
            self.length = length
        }
    }

    /// One result entry returned by the Go differential oracle.
    public struct DiffResult: Decodable, Sendable {
        /// Decoded headers (when a decode op succeeded).
        public let headers: [DiffHeader]?
        /// Base64-encoded bytes (when an encode or Huffman op succeeded).
        public let bytes: String?
        /// Decoded integer (when `quicvarint-decode` succeeded).
        public let value: UInt64?
        /// Consumed byte count (when `quicvarint-decode` succeeded).
        public let consumed: Int?
        /// Decoded HTTP/2 frame headers (when `h2-frame-decode` succeeded).
        public let frames: [DiffH2Frame]?
        /// Error string (when the oracle rejected the input).
        public let error: String?

        /// Decoded raw bytes from ``bytes``.
        public var decodedBytes: [UInt8]? {
            bytes.flatMap { Data(base64Encoded: $0).map(Array.init) }
        }
    }

    private struct DiffResponse: Decodable {
        let results: [DiffResult]
    }

    /// Runs a batch of differential codec checks against the Go reference implementations
    /// (`golang.org/x/net/http2/hpack` and `github.com/quic-go/qpack`) in one subprocess.
    public static func differential(_ request: DiffRequest) throws -> [DiffResult] {
        guard let executable else {
            throw PeerError.unavailable
        }
        let process = Process()
        let stdin = Pipe()
        let stdout = Pipe()
        let stderr = Pipe()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = ["diff"]
        process.standardInput = stdin
        process.standardOutput = stdout
        process.standardError = stderr
        try process.run()
        let payload = try JSONEncoder().encode(request)
        try stdin.fileHandleForWriting.write(contentsOf: payload)
        try stdin.fileHandleForWriting.close()
        let output = stdout.fileHandleForReading.readDataToEndOfFile()
        let errOutput = stderr.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        guard process.terminationStatus == 0,
            let decoded = try? JSONDecoder().decode(DiffResponse.self, from: output)
        else {
            let text = String(bytes: errOutput.isEmpty ? output : errOutput, encoding: .utf8) ?? ""
            throw PeerError.unreadable(text)
        }
        return decoded.results
    }

    /// `der` as a PEM certificate.
    public static func pemCertificate(_ der: [UInt8]) -> String {
        let base64 = Data(der)
            .base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        return "-----BEGIN CERTIFICATE-----\n\(base64)\n-----END CERTIFICATE-----\n"
    }
}
