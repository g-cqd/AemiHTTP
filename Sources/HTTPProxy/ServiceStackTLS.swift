//
//  ServiceStackTLS.swift
//  HTTPProxy
//
//  Loads a ``ServiceStack/TLSSpec`` (PEM certificate+key or PKCS#12 bundle) into a ``TransportTLS``
//  configuration and selects a TLS-capable ``TransportBackbone`` (``TransportBackbone/portableTLS``
//  under `HTTP_PORTABLE_TLS`, or ``TransportBackbone/networkFramework`` on Apple default builds).
//  Shared by both `ah stack` (``ServiceStackRuntime``) and the `ah serve` / `ah proxy` CLI.
//

internal import Foundation
public import HTTPConcurrency
public import HTTPTransport

/// Loads declarative TLS settings into a ``TransportTLS`` and selects a TLS-capable backbone.
public enum ServiceStackTLS: Sendable {
    /// Failure validating or loading a ``ServiceStack/TLSSpec``.
    public enum LoadError: Error, CustomStringConvertible, Sendable, Equatable {
        /// Neither PEM (`certPath` + `keyPath`) nor `pkcs12Path` was supplied, or both were.
        case invalidSpecification(String)
        /// A configured file could not be read.
        case unreadableFile(path: String, reason: String)
        /// Converting a PEM identity to PKCS#12 for Network.framework failed.
        case identityConversionFailed(String)
        /// The current build has no TLS-capable server backbone for the requested format.
        case unsupported(String)

        /// Human-readable description of the load failure.
        public var description: String {
            switch self {
                case .invalidSpecification(let detail):
                    "invalid TLS configuration: \(detail)"
                case .unreadableFile(let path, let reason):
                    "cannot read TLS file '\(path)': \(reason)"
                case .identityConversionFailed(let detail):
                    "cannot convert PEM identity to PKCS#12: \(detail)"
                case .unsupported(let detail):
                    "TLS configuration unsupported in this build: \(detail)"
            }
        }
    }

    /// Validates `spec` without reading files from disk.
    public static func validate(_ spec: ServiceStack.TLSSpec) throws(LoadError) {
        let hasCert = spec.certPath != nil
        let hasKey = spec.keyPath != nil
        let hasP12 = spec.pkcs12Path != nil
        let hasLocal = spec.localHosts != nil
        if hasCert != hasKey {
            throw .invalidSpecification("both certPath and keyPath must be provided together")
        }
        let modeCount = (hasCert ? 1 : 0) + (hasP12 ? 1 : 0) + (hasLocal ? 1 : 0)
        if modeCount == 0 {
            throw .invalidSpecification(
                "requires certPath+keyPath, pkcs12Path, or localHosts"
            )
        }
        if modeCount > 1 {
            throw .invalidSpecification(
                "specify only one of PEM (certPath/keyPath), pkcs12Path, or localHosts"
            )
        }
        if let hosts = spec.localHosts {
            guard !hosts.isEmpty else {
                throw .invalidSpecification("localHosts must not be empty")
            }
            do {
                _ = try LocalAuthority.normalizeAndValidate(hosts)
            }
            catch {
                throw .invalidSpecification("\(error)")
            }
        }
        guard !spec.alpn.isEmpty else {
            throw .invalidSpecification("alpn must not be empty")
        }
    }

    /// Builds a ``ServerTransport`` for `host:port`, selecting a TLS-capable backbone when `tls`
    /// is provided or the platform's POSIX event-loop backbone for cleartext.
    public static func makeTransport(
        host: String,
        port: UInt16,
        tls: ServiceStack.TLSSpec?,
        reusePort: Bool = false,
        eventLoopCount: Int? = nil,
        performanceProfile: TransportPerformanceProfile = .balanced,
        taskProvider: any TaskProvider = LiveTaskProvider()
    ) throws -> any ServerTransport {
        let backbone: TransportBackbone
        let tlsConfig: TransportTLS?
        if let tls {
            let loaded = try load(tls)
            tlsConfig = loaded.tls
            backbone = loaded.backbone
        }
        else {
            tlsConfig = nil
            #if canImport(Darwin)
                backbone = .posixKqueue
            #else
                backbone = .posixEpoll
            #endif
        }
        return try TransportFactory.make(
            TransportConfiguration(
                host: host,
                port: port,
                backbone: backbone,
                tls: tlsConfig,
                reusePort: reusePort,
                eventLoopCount: eventLoopCount,
                performanceProfile: performanceProfile
            ),
            taskProvider: taskProvider
        )
    }

    /// Loads `spec` from disk and returns the ``TransportTLS`` and matching TLS-capable backbone.
    public static func load(
        _ spec: ServiceStack.TLSSpec
    ) throws(LoadError) -> (tls: TransportTLS, backbone: TransportBackbone) {
        try validate(spec)
        if let localHosts = spec.localHosts {
            let dir =
                spec.localCADirectory.map(URL.init(fileURLWithPath:))
                ?? LocalAuthority.defaultDirectory
            let authority = LocalAuthority(directory: dir)
            let leaf: LocalAuthority.LeafIdentity
            do {
                leaf = try authority.issueLeaf(hosts: localHosts)
            }
            catch {
                throw .identityConversionFailed("\(error)")
            }
            return try loadPEM(
                certPath: leaf.certificateChainPath,
                keyPath: leaf.keyPath,
                alpn: spec.alpn
            )
        }
        if let p12Path = spec.pkcs12Path {
            return try loadPKCS12(path: p12Path, spec: spec)
        }
        guard let certPath = spec.certPath, let keyPath = spec.keyPath else {
            throw .invalidSpecification("requires certPath+keyPath, pkcs12Path, or localHosts")
        }
        return try loadPEM(certPath: certPath, keyPath: keyPath, alpn: spec.alpn)
    }

    private static func loadPKCS12(
        path: String,
        spec: ServiceStack.TLSSpec
    ) throws(LoadError) -> (tls: TransportTLS, backbone: TransportBackbone) {
        #if canImport(Network)
            let bytes = try readBytes(atPath: path)
            let passphrase = resolvedPassphrase(spec)
            let tls = TransportTLS(
                pkcs12: bytes,
                passphrase: passphrase,
                applicationProtocols: spec.alpn
            )
            return (tls, .networkFramework)
        #else
            throw .unsupported(
                "PKCS#12 server identities require Apple's Network.framework; "
                    + "use PEM (certPath/keyPath) with HTTP_PORTABLE_TLS=1"
            )
        #endif
    }

    private static func loadPEM(
        certPath: String,
        keyPath: String,
        alpn: [String]
    ) throws(LoadError) -> (tls: TransportTLS, backbone: TransportBackbone) {
        let certPEM = try readUTF8(atPath: certPath)
        let keyPEM = try readUTF8(atPath: keyPath)
        #if HTTP_PORTABLE_TLS
            let tls = TransportTLS(
                pemIdentity: TransportTLS.PEMIdentity(
                    certificateChainPEM: certPEM,
                    privateKeyPEM: keyPEM
                ),
                applicationProtocols: alpn
            )
            return (tls, .portableTLS)
        #elseif canImport(Network)
            // Network.framework loads identities from PKCS#12 only; convert the PEM pair in a
            // private 0700 scratch directory with a random ephemeral passphrase, then delete it.
            let (p12Bytes, passphrase) = try convertPEMToPKCS12(
                certPath: certPath,
                keyPath: keyPath,
                certPEM: certPEM,
                keyPEM: keyPEM
            )
            let tls = TransportTLS(
                pkcs12: p12Bytes,
                passphrase: passphrase,
                applicationProtocols: alpn
            )
            return (tls, .networkFramework)
        #else
            _ = (certPEM, keyPEM)
            throw .unsupported(
                "PEM TLS listeners on this platform require building with HTTP_PORTABLE_TLS=1"
            )
        #endif
    }

    private static func resolvedPassphrase(_ spec: ServiceStack.TLSSpec) -> String {
        if let envName = spec.pkcs12PassphraseEnv,
            let envValue = ProcessInfo.processInfo.environment[envName]
        {
            return envValue
        }
        return spec.pkcs12Passphrase ?? ""
    }

    private static func readBytes(atPath path: String) throws(LoadError) -> [UInt8] {
        do {
            let data = try Data(contentsOf: URL(fileURLWithPath: path))
            return [UInt8](data)
        }
        catch {
            throw .unreadableFile(path: path, reason: "\(error)")
        }
    }

    private static func readUTF8(atPath path: String) throws(LoadError) -> String {
        let bytes = try readBytes(atPath: path)
        guard let text = String(bytes: bytes, encoding: .utf8) else {
            throw .unreadableFile(path: path, reason: "file is not valid UTF-8")
        }
        return text
    }

    #if canImport(Network) && !HTTP_PORTABLE_TLS
        private static func convertPEMToPKCS12(
            certPath: String,
            keyPath: String,
            certPEM: String,
            keyPEM: String
        ) throws(LoadError) -> (pkcs12: [UInt8], passphrase: String) {
            _ = (certPEM, keyPEM)
            let fm = FileManager.default
            let dir = fm.temporaryDirectory
                .appendingPathComponent("ah-tls-\(UUID().uuidString)")
            do {
                try fm.createDirectory(
                    at: dir,
                    withIntermediateDirectories: true,
                    attributes: [.posixPermissions: 0o700]
                )
            }
            catch {
                throw .identityConversionFailed("cannot create scratch dir: \(error)")
            }
            defer { try? fm.removeItem(at: dir) }

            let passphrase = UUID().uuidString.replacingOccurrences(of: "-", with: "")
            let outPath = dir.appendingPathComponent("identity.p12").path
            let process = Process()
            // `/usr/bin/openssl` (LibreSSL on macOS) always produces PBES1/3DES PKCS#12 accepted
            // by `SecPKCS12Import` without needing OpenSSL 3's `-legacy` flag.
            process.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
            process.arguments = [
                "pkcs12", "-export",
                "-in", certPath,
                "-inkey", keyPath,
                "-out", outPath,
                "-passout", "pass:\(passphrase)"
            ]
            let stderr = Pipe()
            process.standardOutput = Pipe()
            process.standardError = stderr
            do {
                try process.run()
                process.waitUntilExit()
            }
            catch {
                throw .identityConversionFailed("cannot run /usr/bin/openssl: \(error)")
            }
            guard process.terminationStatus == 0 else {
                let errData = stderr.fileHandleForReading.readDataToEndOfFile()
                let errText = String(bytes: errData, encoding: .utf8) ?? ""
                let trimmed = errText.trimmingCharacters(in: .whitespacesAndNewlines)
                throw .identityConversionFailed(
                    "openssl pkcs12 exited \(process.terminationStatus): \(trimmed)"
                )
            }
            let bytes = try readBytes(atPath: outPath)
            return (bytes, passphrase)
        }
    #endif
}
