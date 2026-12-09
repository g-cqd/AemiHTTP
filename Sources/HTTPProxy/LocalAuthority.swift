//
//  LocalAuthority.swift
//  HTTPProxy
//
//  Gap G2: local development Certificate Authority persisted on disk (`root.pem` + `root-key.pem`
//  with `0600` permissions inside a `0700` directory), issuing on-demand leaf certificates for
//  arbitrary DNS and IP SANs with automatic caching and renewal, plus macOS System keychain trust
//  installation (`ah trust`).
//

public import Foundation
internal import HTTPCore
internal import HTTPTransport

/// Persisted local development CA that issues leaf certificates for arbitrary DNS and IP SANs.
public struct LocalAuthority: Sendable {
    /// Failure creating the root CA, validating host SANs, issuing a leaf, or installing trust.
    public enum AuthorityError: Error, CustomStringConvertible, Sendable, Equatable {
        /// One of the requested host names or IP literals failed syntax validation.
        case invalidHost(String)
        /// Filesystem setup or permission enforcement failed.
        case filesystemError(String)
        /// An `openssl` or `security` command failed.
        case commandFailed(String)
        /// Trust installation is unsupported on this platform.
        case unsupportedPlatform(String)

        /// Human-readable error message.
        public var description: String {
            switch self {
                case .invalidHost(let host):
                    "invalid TLS host/SAN '\(host)'"
                case .filesystemError(let detail):
                    "local CA filesystem error: \(detail)"
                case .commandFailed(let detail):
                    "local CA command failed: \(detail)"
                case .unsupportedPlatform(let detail):
                    "local CA trust installation unsupported: \(detail)"
            }
        }
    }

    /// Files for the persisted local root CA.
    public struct RootIdentity: Sendable, Equatable {
        /// Path to the root CA PEM certificate (`root.pem`).
        public let certificatePath: String
        /// Path to the root CA PEM private key (`root-key.pem`).
        public let keyPath: String
    }

    /// Files for an issued leaf certificate chain and its private key.
    public struct LeafIdentity: Sendable, Equatable {
        /// Path to the PEM certificate chain (`leaf + root`).
        public let certificateChainPath: String
        /// Path to the leaf PEM private key.
        public let keyPath: String
        /// Path to the issuing root CA PEM certificate (`root.pem`).
        public let rootCertificatePath: String
    }

    /// Root storage directory containing `root.pem`, `root-key.pem`, and `leaves/`.
    public let directory: URL

    /// Default per-user local CA directory (`~/Library/Application Support/AemiHTTP/local-ca` on
    /// macOS, `~/.local/share/aemihttp/local-ca` on Linux).
    public static var defaultDirectory: URL {
        let home = FileManager.default.homeDirectoryForCurrentUser
        #if canImport(Darwin)
            return
                home
                .appendingPathComponent("Library/Application Support/AemiHTTP/local-ca")
        #else
            return home.appendingPathComponent(".local/share/aemihttp/local-ca")
        #endif
    }

    /// Creates a local CA backed by `directory` (defaults to ``defaultDirectory``).
    public init(directory: URL = Self.defaultDirectory) {
        self.directory = directory
    }

    /// Ensures the persisted root CA exists on disk (creating a 10-year P-256 CA on first use).
    public func ensureRootCA() throws(AuthorityError) -> RootIdentity {
        try ensurePrivateDirectory(directory)
        let certURL = directory.appendingPathComponent("root.pem")
        let keyURL = directory.appendingPathComponent("root-key.pem")
        let fm = FileManager.default
        if fm.fileExists(atPath: certURL.path), fm.fileExists(atPath: keyURL.path) {
            return RootIdentity(certificatePath: certURL.path, keyPath: keyURL.path)
        }
        try runOpenSSL([
            "req", "-x509",
            "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-pkeyopt", "ec_param_enc:named_curve",
            "-sha256", "-nodes",
            "-keyout", keyURL.path,
            "-out", certURL.path,
            "-days", "3650",
            "-subj", "/CN=AemiHTTP Local Development CA",
            "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign"
        ])
        try setPrivateFilePermissions(keyURL)
        return RootIdentity(certificatePath: certURL.path, keyPath: keyURL.path)
    }

    /// Returns a cached or freshly issued leaf certificate chain for `hosts` (DNS names and/or IP
    /// literals), automatically renewing if it expires within 7 days.
    public func issueLeaf(hosts: [String]) throws(AuthorityError) -> LeafIdentity {
        guard !hosts.isEmpty else {
            throw .invalidHost("(empty host list)")
        }
        let normalized = try Self.normalizeAndValidate(hosts)
        let root = try ensureRootCA()
        let leavesDir = directory.appendingPathComponent("leaves")
        try ensurePrivateDirectory(leavesDir)

        let slug = Self.cacheSlug(for: normalized)
        let chainURL = leavesDir.appendingPathComponent("\(slug).chain.pem")
        let keyURL = leavesDir.appendingPathComponent("\(slug).key.pem")
        let fm = FileManager.default
        if fm.fileExists(atPath: chainURL.path),
            fm.fileExists(atPath: keyURL.path),
            isValidForAtLeast(seconds: 604_800, certificatePath: chainURL.path)
        {
            return LeafIdentity(
                certificateChainPath: chainURL.path,
                keyPath: keyURL.path,
                rootCertificatePath: root.certificatePath
            )
        }

        let work = leavesDir.appendingPathComponent(".tmp-\(UUID().uuidString)")
        try ensurePrivateDirectory(work)
        defer { try? fm.removeItem(at: work) }

        let csrURL = work.appendingPathComponent("leaf.csr")
        let extURL = work.appendingPathComponent("ext.cnf")
        let leafURL = work.appendingPathComponent("leaf.pem")
        let tmpKeyURL = work.appendingPathComponent("leaf.key.pem")
        let sanValue =
            normalized.map { host -> String in
                IPAddress(host) != nil ? "IP:\(host)" : "DNS:\(host)"
            }
            .joined(separator: ",")
        let extText = """
            basicConstraints=CA:FALSE
            keyUsage=critical,digitalSignature
            extendedKeyUsage=serverAuth
            subjectAltName=\(sanValue)
            """
        do {
            try Data(extText.utf8).write(to: extURL)
        }
        catch {
            throw .filesystemError("cannot write OpenSSL extension file: \(error)")
        }

        let commonName = normalized[0]
        try runOpenSSL([
            "req", "-new",
            "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-pkeyopt", "ec_param_enc:named_curve",
            "-sha256", "-nodes",
            "-keyout", tmpKeyURL.path,
            "-out", csrURL.path,
            "-subj", "/CN=\(commonName)"
        ])
        try runOpenSSL([
            "x509", "-req",
            "-in", csrURL.path,
            "-CA", root.certificatePath,
            "-CAkey", root.keyPath,
            "-CAcreateserial",
            "-out", leafURL.path,
            "-days", "90",
            "-sha256",
            "-extfile", extURL.path
        ])

        do {
            let leafData = try Data(contentsOf: leafURL)
            let rootData = try Data(contentsOf: URL(fileURLWithPath: root.certificatePath))
            var chainData = leafData
            if chainData.last != 0x0A { chainData.append(0x0A) }
            chainData.append(rootData)
            try chainData.write(to: chainURL, options: .atomic)
            let keyData = try Data(contentsOf: tmpKeyURL)
            try keyData.write(to: keyURL, options: .atomic)
        }
        catch {
            throw .filesystemError("cannot persist issued leaf identity: \(error)")
        }
        try setPrivateFilePermissions(keyURL)
        return LeafIdentity(
            certificateChainPath: chainURL.path,
            keyPath: keyURL.path,
            rootCertificatePath: root.certificatePath
        )
    }

    /// Installs the local root CA into the macOS System keychain as a trusted root (requires admin
    /// privileges; on non-macOS platforms throws ``AuthorityError/unsupportedPlatform(_:)``).
    public func installRootTrust() throws(AuthorityError) -> RootIdentity {
        let root = try ensureRootCA()
        #if canImport(Darwin)
            let process = Process()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/security")
            process.arguments = [
                "add-trusted-cert", "-d", "-r", "trustRoot",
                "-k", "/Library/Keychains/System.keychain",
                root.certificatePath
            ]
            let stderr = Pipe()
            process.standardOutput = Pipe()
            process.standardError = stderr
            do {
                try process.run()
                process.waitUntilExit()
            }
            catch {
                throw .commandFailed("cannot invoke /usr/bin/security: \(error)")
            }
            guard process.terminationStatus == 0 else {
                let err =
                    String(
                        bytes: stderr.fileHandleForReading.readDataToEndOfFile(),
                        encoding: .utf8
                    ) ?? ""
                let trimmed = err.trimmingCharacters(in: .whitespacesAndNewlines)
                throw .commandFailed(
                    "security add-trusted-cert exited \(process.terminationStatus) (run with sudo): \(trimmed)"
                )
            }
            return root
        #else
            throw .unsupportedPlatform(
                "automatic keychain trust is macOS-only; install \(root.certificatePath) into your system CA store"
            )
        #endif
    }

    /// Validates and deduplicates DNS hostnames and IP literals, rejecting OpenSSL metacharacters.
    static func normalizeAndValidate(_ hosts: [String]) throws(AuthorityError) -> [String] {
        var seen: Set<String> = []
        var result: [String] = []
        for raw in hosts {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard !trimmed.isEmpty, trimmed.count <= 253 else {
                throw .invalidHost(raw)
            }
            if IPAddress(trimmed) != nil {
                if seen.insert(trimmed).inserted { result.append(trimmed) }
                continue
            }
            guard isValidDNSName(trimmed) else {
                throw .invalidHost(raw)
            }
            if seen.insert(trimmed).inserted { result.append(trimmed) }
        }
        return result
    }

    private static func isValidDNSName(_ name: String) -> Bool {
        let body = name.hasPrefix("*.") ? String(name.dropFirst(2)) : name
        guard !body.isEmpty, !body.hasPrefix("."), !body.hasSuffix(".") else {
            return false
        }
        let labels = body.split(separator: ".", omittingEmptySubsequences: false)
        guard !labels.isEmpty else {
            return false
        }
        for label in labels {
            guard !label.isEmpty, label.count <= 63,
                !label.hasPrefix("-"), !label.hasSuffix("-")
            else {
                return false
            }
            for byte in label.utf8 {
                let isLower = byte >= 0x61 && byte <= 0x7A
                let isDigit = byte >= 0x30 && byte <= 0x39
                let isHyphen = byte == 0x2D
                guard isLower || isDigit || isHyphen else {
                    return false
                }
            }
        }
        return true
    }

    /// Deterministic filesystem-safe cache key for a set of validated hosts (FNV-1a 64-bit).
    private static func cacheSlug(for hosts: [String]) -> String {
        let joined = hosts.sorted().joined(separator: ",")
        var hash: UInt64 = 0xCBF2_9CE4_8422_2325
        for byte in joined.utf8 {
            hash ^= UInt64(byte)
            hash &*= 0x0000_0100_0000_01B3
        }
        let hex = String(hash, radix: 16)
        return "leaf-" + String(repeating: "0", count: max(0, 16 - hex.count)) + hex
    }

    private func isValidForAtLeast(seconds: Int, certificatePath: String) -> Bool {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: Self.openSSLPath)
        process.arguments = ["x509", "-checkend", "\(seconds)", "-noout", "-in", certificatePath]
        process.standardOutput = Pipe()
        process.standardError = Pipe()
        do {
            try process.run()
            process.waitUntilExit()
            return process.terminationStatus == 0
        }
        catch {
            return false
        }
    }

    private static var openSSLPath: String {
        #if canImport(Darwin)
            return "/usr/bin/openssl"
        #else
            return "/usr/bin/openssl"
        #endif
    }

    private func runOpenSSL(_ arguments: [String]) throws(AuthorityError) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: Self.openSSLPath)
        process.arguments = arguments
        let stderr = Pipe()
        process.standardOutput = Pipe()
        process.standardError = stderr
        do {
            try process.run()
            process.waitUntilExit()
        }
        catch {
            throw .commandFailed("cannot run \(Self.openSSLPath): \(error)")
        }
        guard process.terminationStatus == 0 else {
            let err =
                String(
                    bytes: stderr.fileHandleForReading.readDataToEndOfFile(),
                    encoding: .utf8
                ) ?? ""
            let trimmed = err.trimmingCharacters(in: .whitespacesAndNewlines)
            throw .commandFailed("openssl exited \(process.terminationStatus): \(trimmed)")
        }
    }

    private func ensurePrivateDirectory(_ url: URL) throws(AuthorityError) {
        do {
            try FileManager.default.createDirectory(
                at: url,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
        }
        catch {
            throw .filesystemError("cannot create '\(url.path)': \(error)")
        }
    }

    private func setPrivateFilePermissions(_ url: URL) throws(AuthorityError) {
        do {
            try FileManager.default.setAttributes(
                [.posixPermissions: 0o600],
                ofItemAtPath: url.path
            )
        }
        catch {
            throw .filesystemError("cannot chmod 0600 '\(url.path)': \(error)")
        }
    }
}
