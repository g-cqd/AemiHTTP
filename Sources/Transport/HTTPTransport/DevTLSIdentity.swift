//
//  DevTLSIdentity.swift
//  HTTPTransport
//
//  A DEVELOPMENT / TESTING convenience that mints an ephemeral self-signed PKCS#12 (RFC 7292)
//  identity by shelling out to `openssl`, so the example server and acceptance tests can exercise
//  the TLS + ALPN (h2) path without a real certificate. PRODUCTION callers MUST NOT use this — they
//  supply their own identity through ``TransportTLS`` (a CA-issued or organisation PKCS#12).
//
//  Apple's Security framework offers no public API to *create* a self-signed certificate, so a tiny
//  `openssl` invocation is the pragmatic dev path; the resulting blob is fed through the same
//  ``TransportTLS`` → `SecPKCS12Import` route as a real identity (no special-casing downstream).
//

internal import Foundation

/// Mints throwaway self-signed TLS identities for local development and tests (never for production).
public enum DevTLSIdentity {
    /// A self-signed identity for `commonName`, advertising `applicationProtocols` over ALPN.
    ///
    /// Generates a fresh 2048-bit RSA key and a 1-year self-signed certificate (CN, `localhost`
    /// and `127.0.0.1` SANs, `serverAuth` extended key usage), exports them to a
    /// password-protected PKCS#12, and returns it as a ``TransportTLS``. Throws
    /// ``TransportError/tlsConfigurationFailed(_:)`` if `openssl` is absent or fails.
    public static func selfSigned(
        commonName: String = "localhost",
        passphrase: String = "http-dev",
        applicationProtocols: [String] = ["h2", "http/1.1"]
    ) throws -> TransportTLS {
        let identity = try selfSignedWithCertificate(
            commonName: commonName,
            passphrase: passphrase,
            applicationProtocols: applicationProtocols
        )
        return identity.tls
    }

    /// ``selfSigned(commonName:passphrase:applicationProtocols:)`` together with its certificate as
    /// DER, for a client test that trusts exactly this server.
    ///
    /// `extraDNSNames` join `localhost` in the certificate's SANs, for a test that reaches this
    /// server under another name (through a proxy that maps it here).
    public static func selfSignedWithCertificate(
        commonName: String = "localhost",
        passphrase: String = "http-dev",
        applicationProtocols: [String] = ["h2", "http/1.1"],
        extraDNSNames: [String] = []
    ) throws -> (tls: TransportTLS, certificateDER: [UInt8]) {
        let (pkcs12, certificate) = try makePKCS12(
            commonName: commonName,
            passphrase: passphrase,
            extraDNSNames: extraDNSNames
        )
        let tls = TransportTLS(
            pkcs12: [UInt8](pkcs12),
            passphrase: passphrase,
            applicationProtocols: applicationProtocols
        )
        return (tls, certificate)
    }

    /// The key of a self-signed dev identity.
    public enum KeyAlgorithm: Sendable {
        /// RSA, 2,048 bits.
        case rsa2048
        /// ECDSA over P-256, which the portable TLS engine signs with natively.
        case p256

        var opensslArguments: [String] {
            switch self {
                case .rsa2048:
                    ["-newkey", "rsa:2048"]
                case .p256:
                    [
                        "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-pkeyopt",
                        "ec_param_enc:named_curve"
                    ]
            }
        }
    }

    /// A self-signed identity as PEM texts (RFC 7468) for the PEM intake (G3) and SAN/DER fixtures.
    ///
    /// Returns the certificate and its unencrypted private key. Dev/test only, like everything here.
    /// The certificate carries `DNS:localhost` and `IP:127.0.0.1` SANs (RFC 5280 §4.2.1.6).
    public static func selfSignedPEM(
        commonName: String = "localhost",
        key algorithm: KeyAlgorithm = .rsa2048
    ) throws -> (certificatePEM: String, privateKeyPEM: String) {
        try withScratchDirectory { directory in
            let key = directory.appendingPathComponent("key.pem").path
            let certificate = directory.appendingPathComponent("cert.pem").path
            try run(
                selfSignedReqArguments(
                    key: algorithm,
                    keyPath: key,
                    certificatePath: certificate,
                    commonName: commonName,
                    extensions: [
                        commonName == "localhost"
                            ? "subjectAltName=DNS:localhost,IP:127.0.0.1"
                            : "subjectAltName=DNS:\(commonName),DNS:localhost,IP:127.0.0.1"
                    ]
                )
            )
            return (
                certificatePEM: try text(atPath: certificate),
                privateKeyPEM: try text(atPath: key)
            )
        }
    }

    /// A dev certificate authority plus a leaf certificate it issued, both as DER.
    ///
    /// The fixture for chain-validation (trust-roots, RFC 5280 §6) tests: `[leaf]` must validate to
    /// `[authority]`. Dev/test only.
    public static func issuedChainDER(
        leafCommonName: String = "client"
    ) throws -> (authority: [UInt8], leaf: [UInt8]) {
        try withScratchDirectory { directory in
            let authorityKey = directory.appendingPathComponent("ca-key.pem").path
            let authorityCertificate = directory.appendingPathComponent("ca-cert.pem").path
            let leafKey = directory.appendingPathComponent("leaf-key.pem").path
            let request = directory.appendingPathComponent("leaf.csr").path
            let leafCertificate = directory.appendingPathComponent("leaf-cert.pem").path
            try run(
                selfSignedReqArguments(
                    key: .rsa2048,
                    keyPath: authorityKey,
                    certificatePath: authorityCertificate,
                    commonName: "Dev HTTP CA",
                    extensions: []
                )
            )
            try run([
                "req", "-new", "-newkey", "rsa:2048", "-sha256", "-nodes",
                "-keyout", leafKey, "-out", request, "-subj", "/CN=\(leafCommonName)"
            ])
            try run([
                "x509", "-req", "-in", request, "-CA", authorityCertificate,
                "-CAkey", authorityKey, "-CAcreateserial", "-sha256",
                "-out", leafCertificate, "-days", "365"
            ])
            return (
                authority: try derCertificate(atPath: authorityCertificate),
                leaf: try derCertificate(atPath: leafCertificate)
            )
        }
    }

    /// Builds `openssl req -x509` arguments for a self-signed dev trust anchor.
    ///
    /// Always sets `basicConstraints=critical,CA:TRUE`: LibreSSL omits BasicConstraints unless
    /// requested, and `RFC5280Policy` requires a self-signed trust anchor to be marked as a CA.
    private static func selfSignedReqArguments(
        key algorithm: KeyAlgorithm,
        keyPath: String,
        certificatePath: String,
        commonName: String,
        extensions: [String]
    ) -> [String] {
        var arguments =
            ["req", "-x509"] + algorithm.opensslArguments + [
                "-sha256", "-nodes",
                "-keyout", keyPath, "-out", certificatePath, "-days", "365",
                "-subj", "/CN=\(commonName)",
                "-addext", "basicConstraints=critical,CA:TRUE"
            ]
        for entry in extensions {
            arguments += ["-addext", entry]
        }
        return arguments
    }

    /// Runs `body` with a fresh scratch directory, removing it afterwards.
    private static func withScratchDirectory<T>(
        _ body: (URL) throws -> T
    ) throws -> T {
        let manager = FileManager.default
        let directory = manager.temporaryDirectory.appendingPathComponent(
            "http-dev-tls-\(UUID().uuidString)",
            isDirectory: true
        )
        try manager.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? manager.removeItem(at: directory) }
        return try body(directory)
    }

    /// The UTF-8 contents of the file at `path`, or a typed error.
    private static func text(atPath path: String) throws -> String {
        guard let data = FileManager.default.contents(atPath: path) else {
            throw TransportError.tlsConfigurationFailed("openssl produced no output at \(path)")
        }
        return String(decoding: data, as: Unicode.UTF8.self)
    }

    /// The DER bytes of the first CERTIFICATE block in the PEM file at `path` (RFC 7468).
    private static func derCertificate(atPath path: String) throws -> [UInt8] {
        let pem = try text(atPath: path)
        let block = PEMDocument.parse(pem).first { $0.label == "CERTIFICATE" }
        guard let block else {
            throw TransportError.tlsConfigurationFailed("no CERTIFICATE block at \(path)")
        }
        return block.der
    }

    private static func makePKCS12(
        commonName: String,
        passphrase: String,
        extraDNSNames: [String] = []
    ) throws -> (pkcs12: Data, certificateDER: [UInt8]) {
        let names = (["localhost"] + extraDNSNames).map { "DNS:\($0)" }.joined(separator: ",")
        let manager = FileManager.default
        let directory = manager.temporaryDirectory.appendingPathComponent(
            "http-dev-tls-\(UUID().uuidString)",
            isDirectory: true
        )
        try manager.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? manager.removeItem(at: directory) }

        let key = directory.appendingPathComponent("key.pem").path
        let certificate = directory.appendingPathComponent("cert.pem").path
        let bundle = directory.appendingPathComponent("identity.p12").path

        try run(
            selfSignedReqArguments(
                key: .rsa2048,
                keyPath: key,
                certificatePath: certificate,
                commonName: commonName,
                extensions: [
                    "subjectAltName=\(names),IP:127.0.0.1",
                    // Apple's TLS server policy refuses a certificate without serverAuth (macOS 10.15+).
                    "extendedKeyUsage=serverAuth"
                ]
            )
        )
        // OpenSSL 3 defaults to AES-256 PKCS#12, which older `SecPKCS12Import` rejects; `-legacy`
        // restores the SHA1/3DES form it reads. LibreSSL (no `-legacy` flag) already emits that form.
        var export = [
            "pkcs12", "-export", "-inkey", key, "-in", certificate, "-out", bundle,
            "-name", commonName, "-passout", "pass:\(passphrase)"
        ]
        if try isOpenSSL3OrNewer() { export.insert("-legacy", at: 2) }
        try run(export)

        guard let data = manager.contents(atPath: bundle) else {
            throw TransportError.tlsConfigurationFailed("openssl produced no PKCS#12 output")
        }
        return (data, try derCertificate(atPath: certificate))
    }

    /// Whether the resolved `openssl` is OpenSSL 3+ (which needs `-legacy`) rather than LibreSSL.
    private static func isOpenSSL3OrNewer() throws -> Bool {
        let version = try capture(["version"])
        return version.contains("OpenSSL 3") || version.contains("OpenSSL 4")
    }

    /// Runs `openssl` with `arguments`, throwing with stderr on a non-zero exit.
    private static func run(_ arguments: [String]) throws {
        _ = try invoke(arguments, captureOutput: false)
    }

    /// Runs `openssl version` (etc.) and returns its standard output.
    private static func capture(_ arguments: [String]) throws -> String {
        try invoke(arguments, captureOutput: true)
    }

    private static func invoke(_ arguments: [String], captureOutput _: Bool) throws -> String {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        process.arguments = ["openssl"] + arguments
        // Scrub inherited environment to a minimal allowlist so untrusted variables never reach openssl.
        var cleanEnv: [String: String] = [:]
        for key in ["PATH", "HOME", "TMPDIR", "LANG", "LC_ALL"] {
            if let value = ProcessInfo.processInfo.environment[key] {
                cleanEnv[key] = value
            }
        }
        process.environment = cleanEnv
        let output = Pipe()
        let errors = Pipe()
        process.standardOutput = output
        process.standardError = errors
        do {
            try process.run()
        }
        catch {
            throw TransportError.tlsConfigurationFailed("could not launch openssl: \(error)")
        }
        let watchdog = DispatchWorkItem {
            if process.isRunning { process.terminate() }
        }
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 30, execute: watchdog)
        // Drain before waiting so a large write cannot deadlock against a full pipe buffer.
        let stdout = output.fileHandleForReading.readDataToEndOfFile()
        let stderr = errors.fileHandleForReading.readDataToEndOfFile()
        // nosemgrep: swift-process-wait-without-deadline
        process.waitUntilExit()
        watchdog.cancel()
        guard process.terminationStatus == 0 else {
            throw TransportError.tlsConfigurationFailed(
                "openssl \(arguments.first ?? "") failed: "
                    + String(decoding: stderr, as: Unicode.UTF8.self)
            )
        }
        return String(decoding: stdout, as: Unicode.UTF8.self)
    }
}
