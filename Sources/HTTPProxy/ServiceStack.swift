//
//  ServiceStack.swift
//  HTTPProxy
//
//  Declarative multi-application / multi-process stack definition (`ServiceStack`) that lets `ah`
//  (or any Swift program embedding `HTTPProxy`) define and supervise multiple listener sites,
//  static + reverse-proxy edges, per-path / `Accept`-negotiated routes, and managed child backend
//  processes from a single JSON definition with hot responder reload (`SIGHUP` + config file watch).
//

internal import Foundation
internal import HTTPCore

/// Declarative definition of a multi-listener, multi-process HTTP edge stack.
public struct ServiceStack: Codable, Sendable, Equatable {
    /// One managed child process supervised by ``ProcessSupervisor`` (for example, an app backend, MCP server,
    /// or worker pool).
    public struct ProcessSpec: Codable, Sendable, Equatable {
        /// Unique logical name within the stack.
        public var name: String
        /// Absolute path to the executable binary.
        public var executable: String
        /// Command-line arguments passed to each replica.
        public var arguments: [String]
        /// Optional working directory for spawned replicas.
        public var workingDirectory: String?
        /// Additional environment variables merged over the parent environment.
        public var environment: [String: String]?
        /// Environment policy (`"scrubbed"` default, or `"inherit"`).
        public var environmentPolicy: String?
        /// Extra parent environment variable names preserved under `"scrubbed"` policy.
        public var allowedEnvironmentKeys: [String]?
        /// Number of supervised replicas to run (minimum 1).
        public var instances: Int
        /// Optional environment variable receiving `basePort + replicaIndex`.
        public var portEnvVar: String?
        /// Starting TCP port assigned to replica 0 when `portEnvVar` is set.
        public var basePort: UInt16?
        /// Optional HTTP readiness probe path.
        public var readyPath: String?
        /// Readiness wait budget in seconds.
        public var readyTimeoutSeconds: Double
        /// Initial crash-restart delay in seconds.
        public var restartBackoffSeconds: Double
        /// Maximum exponential crash-restart delay in seconds.
        public var maxRestartBackoffSeconds: Double
        /// Seconds to wait after `SIGTERM` before sending `SIGKILL`.
        public var shutdownGraceSeconds: Double
        /// Optional OTP restart intensity ceiling: max restarts within `restartWindowSeconds` before escalation.
        public var maxRestarts: Int?
        /// Sliding window in seconds paired with `maxRestarts` (defaults to 60s when `maxRestarts` is set).
        public var restartWindowSeconds: Double?

        /// Creates a new configuration instance.
        public init(
            name: String,
            executable: String,
            arguments: [String] = [],
            workingDirectory: String? = nil,
            environment: [String: String]? = nil,
            environmentPolicy: String? = nil,
            allowedEnvironmentKeys: [String]? = nil,
            instances: Int = 1,
            portEnvVar: String? = nil,
            basePort: UInt16? = nil,
            readyPath: String? = nil,
            readyTimeoutSeconds: Double = 15,
            restartBackoffSeconds: Double = 0.5,
            maxRestartBackoffSeconds: Double = 30,
            shutdownGraceSeconds: Double = 5,
            maxRestarts: Int? = nil,
            restartWindowSeconds: Double? = nil
        ) {
            self.name = name
            self.executable = executable
            self.arguments = arguments
            self.workingDirectory = workingDirectory
            self.environment = environment
            self.environmentPolicy = environmentPolicy
            self.allowedEnvironmentKeys = allowedEnvironmentKeys
            self.instances = max(1, instances)
            self.portEnvVar = portEnvVar
            self.basePort = basePort
            self.readyPath = readyPath
            self.readyTimeoutSeconds = readyTimeoutSeconds
            self.restartBackoffSeconds = restartBackoffSeconds
            self.maxRestartBackoffSeconds = maxRestartBackoffSeconds
            self.shutdownGraceSeconds = shutdownGraceSeconds
            self.maxRestarts = maxRestarts
            self.restartWindowSeconds = restartWindowSeconds
        }

        private enum CodingKeys: String, CodingKey {
            case name, executable, arguments, workingDirectory, environment
            case environmentPolicy, allowedEnvironmentKeys
            case instances, portEnvVar, basePort, readyPath, readyTimeoutSeconds
            case restartBackoffSeconds, maxRestartBackoffSeconds, shutdownGraceSeconds
            case maxRestarts, restartWindowSeconds
        }

        /// Creates a new configuration instance.
        public init(from decoder: any Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            self.name = try c.decode(String.self, forKey: .name)
            self.executable = try c.decode(String.self, forKey: .executable)
            self.arguments = try c.decodeIfPresent([String].self, forKey: .arguments) ?? []
            self.workingDirectory = try c.decodeIfPresent(String.self, forKey: .workingDirectory)
            self.environment = try c.decodeIfPresent([String: String].self, forKey: .environment)
            self.environmentPolicy = try c.decodeIfPresent(String.self, forKey: .environmentPolicy)
            self.allowedEnvironmentKeys = try c.decodeIfPresent(
                [String].self,
                forKey: .allowedEnvironmentKeys
            )
            self.instances = max(1, try c.decodeIfPresent(Int.self, forKey: .instances) ?? 1)
            self.portEnvVar = try c.decodeIfPresent(String.self, forKey: .portEnvVar)
            self.basePort = try c.decodeIfPresent(UInt16.self, forKey: .basePort)
            self.readyPath = try c.decodeIfPresent(String.self, forKey: .readyPath)
            self.readyTimeoutSeconds =
                try c.decodeIfPresent(Double.self, forKey: .readyTimeoutSeconds) ?? 15
            self.restartBackoffSeconds =
                try c.decodeIfPresent(Double.self, forKey: .restartBackoffSeconds) ?? 0.5
            self.maxRestartBackoffSeconds =
                try c.decodeIfPresent(Double.self, forKey: .maxRestartBackoffSeconds) ?? 30
            self.shutdownGraceSeconds =
                try c.decodeIfPresent(Double.self, forKey: .shutdownGraceSeconds) ?? 5
            self.maxRestarts = try c.decodeIfPresent(Int.self, forKey: .maxRestarts)
            self.restartWindowSeconds = try c.decodeIfPresent(
                Double.self, forKey: .restartWindowSeconds
            )
        }
    }

    /// Dedicated path prefix (or exact path) route inside a ``SiteSpec``.
    public struct PathRouteSpec: Codable, Sendable, Equatable {
        /// Path prefix or exact path to match.
        public var prefix: String
        /// When `true`, match `prefix` verbatim rather than as a path prefix.
        public var exact: Bool
        /// Target upstream URLs (`http://host:port` or `https://host:port`).
        public var upstreams: [String]
        /// Optional leading path prefix stripped before forwarding upstream.
        public var stripPrefix: String?
        /// Optional per-route override for the site's `preserveHost` policy (`nil` inherits site).
        public var preserveHost: Bool?
        /// Optional explicit `Host` header value stamped on upstream requests for this route.
        public var host: String?
        /// Optional dial-failure retry budget in seconds (`nil` inherits the site's setting).
        public var dialRetrySeconds: Double?

        /// Creates a new configuration instance.
        public init(
            prefix: String,
            exact: Bool = false,
            upstreams: [String],
            stripPrefix: String? = nil,
            preserveHost: Bool? = nil,
            host: String? = nil,
            dialRetrySeconds: Double? = nil
        ) {
            self.prefix = prefix
            self.exact = exact
            self.upstreams = upstreams
            self.stripPrefix = stripPrefix
            self.preserveHost = preserveHost
            self.host = host
            self.dialRetrySeconds = dialRetrySeconds
        }

        private enum CodingKeys: String, CodingKey {
            case prefix, exact, upstreams, stripPrefix, preserveHost, host, dialRetrySeconds
        }

        /// Creates a new configuration instance.
        public init(from decoder: any Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            self.prefix = try c.decode(String.self, forKey: .prefix)
            self.exact = try c.decodeIfPresent(Bool.self, forKey: .exact) ?? false
            self.upstreams = try c.decode([String].self, forKey: .upstreams)
            self.stripPrefix = try c.decodeIfPresent(String.self, forKey: .stripPrefix)
            self.preserveHost = try c.decodeIfPresent(Bool.self, forKey: .preserveHost)
            self.host = try c.decodeIfPresent(String.self, forKey: .host)
            self.dialRetrySeconds = try c.decodeIfPresent(Double.self, forKey: .dialRetrySeconds)
        }
    }

    /// Content-negotiated `Accept` media-type route inside a ``SiteSpec`` (for example, `text/markdown`).
    public struct AcceptRouteSpec: Codable, Sendable, Equatable {
        /// Media type matched against the incoming `Accept` header.
        public var mediaType: String
        /// Target upstream URLs (`http://host:port` or `https://host:port`).
        public var upstreams: [String]
        /// Path prefixes excluded from content-negotiated routing.
        public var excludePrefixes: [String]
        /// Optional per-route override for the site's `preserveHost` policy (`nil` inherits site).
        public var preserveHost: Bool?
        /// Optional explicit `Host` header value stamped on upstream requests for this route.
        public var host: String?

        /// Creates a new configuration instance.
        public init(
            mediaType: String,
            upstreams: [String],
            excludePrefixes: [String] = [
                "/api", "/assets", "/worker", "/data", "/symbols", "/fonts"
            ],
            preserveHost: Bool? = nil,
            host: String? = nil
        ) {
            self.mediaType = mediaType
            self.upstreams = upstreams
            self.excludePrefixes = excludePrefixes
            self.preserveHost = preserveHost
            self.host = host
        }

        private enum CodingKeys: String, CodingKey {
            case mediaType, upstreams, excludePrefixes, preserveHost, host
        }

        /// Creates a new configuration instance.
        public init(from decoder: any Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            self.mediaType = try c.decode(String.self, forKey: .mediaType)
            self.upstreams = try c.decode([String].self, forKey: .upstreams)
            self.excludePrefixes =
                try c.decodeIfPresent([String].self, forKey: .excludePrefixes)
                ?? ["/api", "/assets", "/worker", "/data", "/symbols", "/fonts"]
            self.preserveHost = try c.decodeIfPresent(Bool.self, forKey: .preserveHost)
            self.host = try c.decodeIfPresent(String.self, forKey: .host)
        }
    }

    /// Active health-check probe settings for a site's upstreams.
    public struct HealthSpec: Codable, Sendable, Equatable {
        /// HTTP path probed for upstream health (for example, `"/healthz"`).
        public var path: String
        /// Seconds between active health-check sweeps.
        public var intervalSeconds: Int
        /// Per-probe timeout in seconds.
        public var timeoutSeconds: Int

        /// Creates a new configuration instance.
        public init(path: String = "/healthz", intervalSeconds: Int = 10, timeoutSeconds: Int = 3) {
            self.path = path
            self.intervalSeconds = intervalSeconds
            self.timeoutSeconds = timeoutSeconds
        }

        private enum CodingKeys: String, CodingKey {
            case path, intervalSeconds, timeoutSeconds
        }

        /// Creates a new configuration instance.
        public init(from decoder: any Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            self.path = try c.decode(String.self, forKey: .path)
            self.intervalSeconds = try c.decodeIfPresent(Int.self, forKey: .intervalSeconds) ?? 10
            self.timeoutSeconds = try c.decodeIfPresent(Int.self, forKey: .timeoutSeconds) ?? 3
        }
    }

    /// Declarative HTTPS listener configuration for a site (PEM certificate+key or PKCS#12).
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
        /// ALPN protocols advertised on the TLS listener (default `["h2", "http/1.1"]`).
        public var alpn: [String]

        /// Creates a TLS listener specification.
        public init(
            certPath: String? = nil,
            keyPath: String? = nil,
            pkcs12Path: String? = nil,
            pkcs12Passphrase: String? = nil,
            pkcs12PassphraseEnv: String? = nil,
            alpn: [String] = ["h2", "http/1.1"]
        ) {
            self.certPath = certPath
            self.keyPath = keyPath
            self.pkcs12Path = pkcs12Path
            self.pkcs12Passphrase = pkcs12Passphrase
            self.pkcs12PassphraseEnv = pkcs12PassphraseEnv
            self.alpn = alpn
        }

        private enum CodingKeys: String, CodingKey {
            case certPath, keyPath, pkcs12Path, pkcs12Passphrase, pkcs12PassphraseEnv, alpn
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
            self.alpn = try c.decodeIfPresent([String].self, forKey: .alpn) ?? ["h2", "http/1.1"]
        }
    }

    /// One HTTP listener site (static-first + reverse proxy, or pure reverse proxy).
    public struct SiteSpec: Codable, Sendable, Equatable {
        /// Unique logical name within the stack.
        public var name: String
        /// Local bind address (default `"127.0.0.1"`).
        public var host: String
        /// Local TCP listen port (`0` for ephemeral).
        public var port: UInt16
        /// Optional I/O event-loop worker count.
        public var workers: Int?
        /// Enables `.maximumThroughput` server limits and transport profile.
        public var maxThroughput: Bool
        /// Enables on-the-fly response compression middleware.
        public var compress: Bool
        /// Enables permissive CORS middleware.
        public var cors: Bool
        /// Enables default hardening headers middleware.
        public var securityHeaders: Bool
        /// Enables stdout access logging.
        public var accessLog: Bool
        /// Optional per-client requests-per-second limit.
        public var rateLimitPerSecond: Int?
        /// Forwards the incoming `Host` header to upstreams.
        public var preserveHost: Bool
        /// Trusts loopback `Forwarded` / `X-Forwarded-*` headers.
        public var trustLoopback: Bool
        /// Load-balancing policy (`"rr"` or `"p2c"`).
        public var balance: String
        /// Target upstream URLs (`http://host:port` or `https://host:port`).
        public var upstreams: [String]
        /// Optional leading path prefix stripped before forwarding upstream.
        public var stripPrefix: String?
        /// Optional static web root served before falling back to upstreams.
        public var staticDir: String?
        /// Optional relative path to a custom 404 page inside `staticDir`.
        public var notFoundFile: String?
        /// Path prefixes always routed directly to `upstreams`.
        public var proxyPrefixes: [String]
        /// Path prefixes where static `404` falls back to `upstreams`.
        public var fallbackPrefixes: [String]
        /// Dedicated per-path upstream routes checked before static lookup.
        public var pathRoutes: [PathRouteSpec]
        /// Content-negotiated `Accept`-header routes checked before static lookup.
        public var acceptRoutes: [AcceptRouteSpec]
        /// Custom path/extension-to-MIME-type overrides for static files.
        public var mimeTypes: [String: String]
        /// Additional default response headers stamped when absent.
        public var headers: [String: String]
        /// Optional active upstream health-probe configuration.
        public var health: HealthSpec?
        /// Optional in-flight concurrency ceiling for CoDel / Vegas adaptive load shedding.
        public var maxInflight: Int?
        /// Enables TCP Vegas AIMD adaptive concurrency control inside load shedding.
        public var adaptiveConcurrency: Bool
        /// Handler execution placement (`"inline"`, `"adaptive"`, or `"concurrent"`).
        public var handlerExecution: String?
        /// Optional HTTPS listener configuration (PEM or PKCS#12).
        public var tls: TLSSpec?
        /// Static upstream connect-address overrides (`"host:port"` or `"host"` -> IP), keeping
        /// the logical hostname for TLS SNI, certificate verification, and `Host`.
        public var resolve: [String: String]
        /// Optional dial-failure retry budget in seconds (for example `5.0`, akin to `lb_try_duration`).
        public var dialRetrySeconds: Double?
        /// Optional standalone maximum request body size in bytes (overrides only `HTTPLimits.maxBodySize`
        /// without loosening connection-exhaustion bounds).
        public var maxBodySize: Int?

        /// Creates a new configuration instance.
        public init(
            name: String,
            host: String = "127.0.0.1",
            port: UInt16,
            workers: Int? = nil,
            maxThroughput: Bool = true,
            compress: Bool = true,
            cors: Bool = false,
            securityHeaders: Bool = false,
            accessLog: Bool = false,
            rateLimitPerSecond: Int? = nil,
            preserveHost: Bool = true,
            trustLoopback: Bool = true,
            balance: String = "rr",
            upstreams: [String] = [],
            stripPrefix: String? = nil,
            staticDir: String? = nil,
            notFoundFile: String? = nil,
            proxyPrefixes: [String] = [],
            fallbackPrefixes: [String] = [],
            pathRoutes: [PathRouteSpec] = [],
            acceptRoutes: [AcceptRouteSpec] = [],
            mimeTypes: [String: String] = [:],
            headers: [String: String] = [:],
            health: HealthSpec? = nil,
            maxInflight: Int? = nil,
            adaptiveConcurrency: Bool = false,
            handlerExecution: String? = nil,
            tls: TLSSpec? = nil,
            resolve: [String: String] = [:],
            dialRetrySeconds: Double? = nil,
            maxBodySize: Int? = nil
        ) {
            self.name = name
            self.host = host
            self.port = port
            self.workers = workers
            self.maxThroughput = maxThroughput
            self.compress = compress
            self.cors = cors
            self.securityHeaders = securityHeaders
            self.accessLog = accessLog
            self.rateLimitPerSecond = rateLimitPerSecond
            self.preserveHost = preserveHost
            self.trustLoopback = trustLoopback
            self.balance = balance
            self.upstreams = upstreams
            self.stripPrefix = stripPrefix
            self.staticDir = staticDir
            self.notFoundFile = notFoundFile
            self.proxyPrefixes = proxyPrefixes
            self.fallbackPrefixes = fallbackPrefixes
            self.pathRoutes = pathRoutes
            self.acceptRoutes = acceptRoutes
            self.mimeTypes = mimeTypes
            self.headers = headers
            self.health = health
            self.maxInflight = maxInflight
            self.adaptiveConcurrency = adaptiveConcurrency
            self.handlerExecution = handlerExecution
            self.tls = tls
            self.resolve = resolve
            self.dialRetrySeconds = dialRetrySeconds
            self.maxBodySize = maxBodySize
        }

        private enum CodingKeys: String, CodingKey {
            case name, host, port, workers, maxThroughput, compress, cors, securityHeaders
            case accessLog, rateLimitPerSecond, preserveHost, trustLoopback, balance
            case upstreams, stripPrefix, staticDir, notFoundFile
            case proxyPrefixes, fallbackPrefixes, pathRoutes, acceptRoutes
            case mimeTypes, headers, health
            case maxInflight, adaptiveConcurrency, handlerExecution, tls, resolve
            case dialRetrySeconds, maxBodySize
        }

        /// Creates a new configuration instance.
        public init(from decoder: any Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            self.name = try c.decode(String.self, forKey: .name)
            self.host = try c.decodeIfPresent(String.self, forKey: .host) ?? "127.0.0.1"
            self.port = try c.decode(UInt16.self, forKey: .port)
            self.workers = try c.decodeIfPresent(Int.self, forKey: .workers)
            self.maxThroughput = try c.decodeIfPresent(Bool.self, forKey: .maxThroughput) ?? true
            self.compress = try c.decodeIfPresent(Bool.self, forKey: .compress) ?? true
            self.cors = try c.decodeIfPresent(Bool.self, forKey: .cors) ?? false
            self.securityHeaders =
                try c.decodeIfPresent(Bool.self, forKey: .securityHeaders) ?? false
            self.accessLog = try c.decodeIfPresent(Bool.self, forKey: .accessLog) ?? false
            self.rateLimitPerSecond = try c.decodeIfPresent(Int.self, forKey: .rateLimitPerSecond)
            self.preserveHost = try c.decodeIfPresent(Bool.self, forKey: .preserveHost) ?? true
            self.trustLoopback = try c.decodeIfPresent(Bool.self, forKey: .trustLoopback) ?? true
            self.balance = try c.decodeIfPresent(String.self, forKey: .balance) ?? "rr"
            self.upstreams = try c.decodeIfPresent([String].self, forKey: .upstreams) ?? []
            self.stripPrefix = try c.decodeIfPresent(String.self, forKey: .stripPrefix)
            self.staticDir = try c.decodeIfPresent(String.self, forKey: .staticDir)
            self.notFoundFile = try c.decodeIfPresent(String.self, forKey: .notFoundFile)
            self.proxyPrefixes = try c.decodeIfPresent([String].self, forKey: .proxyPrefixes) ?? []
            self.fallbackPrefixes =
                try c.decodeIfPresent([String].self, forKey: .fallbackPrefixes) ?? []
            self.pathRoutes = try c.decodeIfPresent([PathRouteSpec].self, forKey: .pathRoutes) ?? []
            self.acceptRoutes =
                try c.decodeIfPresent([AcceptRouteSpec].self, forKey: .acceptRoutes) ?? []
            self.mimeTypes = try c.decodeIfPresent([String: String].self, forKey: .mimeTypes) ?? [:]
            self.headers = try c.decodeIfPresent([String: String].self, forKey: .headers) ?? [:]
            self.health = try c.decodeIfPresent(HealthSpec.self, forKey: .health)
            self.maxInflight = try c.decodeIfPresent(Int.self, forKey: .maxInflight)
            self.adaptiveConcurrency =
                try c.decodeIfPresent(Bool.self, forKey: .adaptiveConcurrency) ?? false
            self.handlerExecution = try c.decodeIfPresent(String.self, forKey: .handlerExecution)
            self.tls = try c.decodeIfPresent(TLSSpec.self, forKey: .tls)
            self.resolve = try c.decodeIfPresent([String: String].self, forKey: .resolve) ?? [:]
            self.dialRetrySeconds = try c.decodeIfPresent(Double.self, forKey: .dialRetrySeconds)
            self.maxBodySize = try c.decodeIfPresent(Int.self, forKey: .maxBodySize)
        }
    }

    /// Supervised child backend process groups.
    public var processes: [ProcessSpec]
    /// HTTP listener sites managed by the stack.
    public var sites: [SiteSpec]

    /// Creates a new configuration instance.
    public init(processes: [ProcessSpec] = [], sites: [SiteSpec] = []) {
        self.processes = processes
        self.sites = sites
    }

    private enum CodingKeys: String, CodingKey {
        case processes, sites
    }

    /// Creates a new configuration instance.
    public init(from decoder: any Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.processes = try c.decodeIfPresent([ProcessSpec].self, forKey: .processes) ?? []
        self.sites = try c.decodeIfPresent([SiteSpec].self, forKey: .sites) ?? []
    }

    /// Loads and validates a ``ServiceStack`` JSON file from disk.
    public static func load(fromFile path: String) throws -> Self {
        let data = try Data(contentsOf: URL(fileURLWithPath: path))
        return try JSONDecoder().decode(Self.self, from: data)
    }
}
