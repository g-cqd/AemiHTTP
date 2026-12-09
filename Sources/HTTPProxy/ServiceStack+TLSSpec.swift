//
//  ServiceStack+TLSSpec.swift
//  HTTPProxy
//
//  Declarative HTTPS listener configuration (`ServiceStack.TLSSpec`) supporting PEM cert+key,
//  PKCS#12 bundles, and automatic local development CA certificates (`LocalAuthority`).
//

extension ServiceStack {
    /// Declarative HTTPS listener configuration for a site (PEM, PKCS#12, or local dev CA).
    public struct TLSSpec: Codable, Sendable, Equatable {
        /// Path to a PEM certificate (or certificate chain) file.
        public var certPath: String?
        /// Path to the unencrypted PEM private key matching `certPath`.
        public var keyPath: String?
        /// Path to a PKCS#12 identity bundle (Apple Network.framework).
        public var pkcs12Path: String?
        /// Literal passphrase for `pkcs12Path` (prefer `pkcs12PassphraseEnv` in committed configs).
        public var pkcs12Passphrase: String?
        /// Environment variable holding the passphrase for `pkcs12Path`.
        public var pkcs12PassphraseEnv: String?
        /// DNS names and/or IP literals to issue an automatic leaf certificate for from the local
        /// development CA (``LocalAuthority``).
        public var localHosts: [String]?
        /// Optional custom directory for the local development CA (defaults to per-user CA dir).
        public var localCADirectory: String?
        /// ALPN protocols advertised on the TLS listener (default `["h2", "http/1.1"]`).
        public var alpn: [String]

        /// Creates a TLS listener specification.
        public init(
            certPath: String? = nil,
            keyPath: String? = nil,
            pkcs12Path: String? = nil,
            pkcs12Passphrase: String? = nil,
            pkcs12PassphraseEnv: String? = nil,
            localHosts: [String]? = nil,
            localCADirectory: String? = nil,
            alpn: [String] = ["h2", "http/1.1"]
        ) {
            self.certPath = certPath
            self.keyPath = keyPath
            self.pkcs12Path = pkcs12Path
            self.pkcs12Passphrase = pkcs12Passphrase
            self.pkcs12PassphraseEnv = pkcs12PassphraseEnv
            self.localHosts = localHosts
            self.localCADirectory = localCADirectory
            self.alpn = alpn
        }

        private enum CodingKeys: String, CodingKey {
            case certPath, keyPath, pkcs12Path, pkcs12Passphrase, pkcs12PassphraseEnv
            case localHosts, localCADirectory, alpn
        }

        /// Decodes a TLS specification, defaulting `alpn` to `["h2", "http/1.1"]`.
        public init(from decoder: any Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            self.certPath = try c.decodeIfPresent(String.self, forKey: .certPath)
            self.keyPath = try c.decodeIfPresent(String.self, forKey: .keyPath)
            self.pkcs12Path = try c.decodeIfPresent(String.self, forKey: .pkcs12Path)
            self.pkcs12Passphrase = try c.decodeIfPresent(String.self, forKey: .pkcs12Passphrase)
            self.pkcs12PassphraseEnv = try c.decodeIfPresent(
                String.self,
                forKey: .pkcs12PassphraseEnv
            )
            self.localHosts = try c.decodeIfPresent([String].self, forKey: .localHosts)
            self.localCADirectory = try c.decodeIfPresent(String.self, forKey: .localCADirectory)
            self.alpn = try c.decodeIfPresent([String].self, forKey: .alpn) ?? ["h2", "http/1.1"]
        }
    }
}
