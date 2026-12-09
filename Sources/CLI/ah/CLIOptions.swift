//
//  CLIOptions.swift
//  ah
//
//  Zero-dependency argument parser for `ah` (`serve`, `proxy`, and `stack` subcommands).
//

internal import Foundation
internal import HTTPCore
internal import HTTPProxy

struct CLIOptions: Sendable {
    enum ParseError: Error, CustomStringConvertible {
        case message(String)

        var description: String {
            switch self {
                case .message(let text):
                    text
            }
        }
    }

    struct CommonConfig: Sendable {
        var host = "127.0.0.1"
        var port: UInt16 = 8_080
        var cors = false
        var compress = false
        var securityHeaders = true
        var accessLog = true
        var rateLimitPerSecond: Int?
        var workers: Int?
        var processes: Int?
        var maxThroughput = true
        var maxBodySize: Int?
        var tlsCertPath: String?
        var tlsKeyPath: String?
        var tlsPKCS12Path: String?
        var tlsPKCS12Passphrase: String?
        var tlsPKCS12PassphraseEnv: String?

        var tlsSpec: ServiceStack.TLSSpec? {
            guard tlsCertPath != nil || tlsKeyPath != nil || tlsPKCS12Path != nil else {
                return nil
            }
            return ServiceStack.TLSSpec(
                certPath: tlsCertPath,
                keyPath: tlsKeyPath,
                pkcs12Path: tlsPKCS12Path,
                pkcs12Passphrase: tlsPKCS12Passphrase,
                pkcs12PassphraseEnv: tlsPKCS12PassphraseEnv
            )
        }
    }

    struct ServeConfig: Sendable {
        var directory = "."
        var spa = false
        var autoindex = false
        var liveReload = false
    }

    struct PathRouteSpec: Sendable {
        var prefix: String
        var exact: Bool
        var upstreams: [ProxyUpstream]
        var preserveHost: Bool?
    }

    struct AcceptRouteSpec: Sendable {
        var mediaType: String
        var upstreams: [ProxyUpstream]
    }

    struct ProxyConfig: Sendable {
        var upstreams: [ProxyUpstream] = []
        var stripPrefix: String?
        var preserveHost = false
        var trustLoopback = false
        var balancing: LoadBalancerPolicy = .powerOfTwoChoices
        var staticDir: String?
        var notFoundFile: String?
        var proxyPrefixes: [String] = []
        var fallbackPrefixes: [String] = []
        var pathRoutes: [PathRouteSpec] = []
        var acceptRoutes: [AcceptRouteSpec] = []
        var acceptExcludePrefixes: [String] = [
            "/api", "/assets", "/worker", "/data", "/symbols", "/fonts"
        ]
        var customMIMETypes: [String: String] = [:]
        var extraHeaders: [HTTPField] = []
        var resolveOverrides: [String: String] = [:]
        var dialRetryMilliseconds = 0
        var healthPath: String?
        var healthIntervalSeconds = 10
        var healthTimeoutSeconds = 3
    }

    struct StackConfig: Sendable {
        var configPath: String
        var watch = true
        var validateOnly = false
        var adminSocketPath: String?
    }

    struct InspectConfig: Sendable {
        var socketPath: String
        var action: String
    }

    enum Command: Sendable {
        case help
        case serve(ServeConfig)
        case proxy(ProxyConfig)
        case stack(StackConfig)
        case inspect(InspectConfig)
    }

    let command: Command
    let common: CommonConfig

    static let usage = [
        "Usage:",
        "  ah serve [dir] [--host 127.0.0.1] [--port 8080] [--spa] [--autoindex] [--live-reload]",
        "                 [--workers N] [--processes N] [--max-throughput] [--cors] [--compress] [--rate-limit N]",
        "                 [--tls-cert <pem> --tls-key <pem> | --tls-p12 <p12> [--tls-pass <pass>]]",
        "                 [--no-security-headers] [--quiet]",
        "  ah proxy --to http://host:port[,http://host2:port2] [--strip-prefix /api]",
        "           [--host 127.0.0.1] [--port 8080] [--preserve-host] [--trust-loopback]",
        "           [--balance p2c|rr] [--health-path /healthz] [--health-interval 10]",
        "           [--static-dir <dir>] [--not-found-file 404.html]",
        "           [--proxy-prefix /api] [--fallback-prefix /docs]",
        "           [--route /mcp=http://127.0.0.1:3133] [--route-exact /=http://127.0.0.1:3134]",
        "           [--accept-route text/markdown=http://127.0.0.1:3134]",
        "           [--mime pathOrExt=type] [--header 'Name: Value'] [--resolve host[:port]=ip]",
        "           [--workers N] [--max-throughput] [--cors] [--compress] [--rate-limit N]",
        "           [--tls-cert <pem> --tls-key <pem> | --tls-p12 <p12> [--tls-pass <pass>]]",
        "           [--no-security-headers] [--quiet]",
        "  ah stack <stack.json> [--no-watch] [--validate] [--admin-socket <path>]",
        "  ah inspect --socket <path> [status|reload|drain]"
    ]
    .joined(separator: "\n")

    static func parse(_ args: [String]) throws -> Self {
        guard let first = args.first else {
            return Self(command: .help, common: CommonConfig())
        }
        if first == "-h" || first == "--help" || first == "help" {
            return Self(command: .help, common: CommonConfig())
        }
        let rest = Array(args.dropFirst())
        switch first {
            case "serve":
                return try parseServe(rest)
            case "proxy":
                return try parseProxy(rest)
            case "stack":
                return try parseStack(rest)
            case "inspect":
                return try parseInspect(rest)
            default:
                throw ParseError.message("unknown subcommand '\(first)'")
        }
    }

    static func requireValue(_ args: [String], after index: Int, flag: String) throws -> String {
        guard index + 1 < args.count else {
            throw ParseError.message("\(flag) requires a value")
        }
        return args[index + 1]
    }

    private static func parseStack(_ args: [String]) throws -> Self {
        var configPath: String?
        var watch = true
        var validateOnly = false
        var adminSocket: String?
        var i = 0
        while i < args.count {
            let arg = args[i]
            switch arg {
                case "--no-watch":
                    watch = false
                    i += 1
                case "--watch":
                    watch = true
                    i += 1
                case "--validate":
                    validateOnly = true
                    i += 1
                case "--admin-socket":
                    adminSocket = try requireValue(args, after: i, flag: "--admin-socket")
                    i += 2
                default:
                    guard !arg.hasPrefix("-") else {
                        throw ParseError.message("unknown flag '\(arg)'")
                    }
                    configPath = arg
                    i += 1
            }
        }
        guard let configPath else {
            throw ParseError.message("stack requires a JSON config path")
        }
        return Self(
            command: .stack(
                StackConfig(
                    configPath: configPath,
                    watch: watch,
                    validateOnly: validateOnly,
                    adminSocketPath: adminSocket
                )
            ),
            common: CommonConfig()
        )
    }

    private static func parseInspect(_ args: [String]) throws -> Self {
        var socketPath: String?
        var action = "status"
        var i = 0
        while i < args.count {
            let arg = args[i]
            if arg == "--socket" {
                socketPath = try requireValue(args, after: i, flag: "--socket")
                i += 2
            }
            else if arg.hasPrefix("-") {
                throw ParseError.message("unknown flag '\(arg)'")
            }
            else {
                action = arg
                i += 1
            }
        }
        guard let socketPath else {
            throw ParseError.message("inspect requires --socket <path>")
        }
        guard action == "status" || action == "reload" || action == "drain" else {
            throw ParseError.message("inspect action must be status, reload, or drain")
        }
        return Self(
            command: .inspect(InspectConfig(socketPath: socketPath, action: action)),
            common: CommonConfig()
        )
    }

    private static func parseServe(_ args: [String]) throws -> Self {
        var common = CommonConfig()
        var serve = ServeConfig()
        var i = 0
        while i < args.count {
            let arg = args[i]
            if let consumed = try parseCommonFlag(args, index: i, into: &common) {
                i += consumed
                continue
            }
            switch arg {
                case "--spa":
                    serve.spa = true
                case "--autoindex":
                    serve.autoindex = true
                case "--live-reload":
                    serve.liveReload = true
                default:
                    guard !arg.hasPrefix("-") else {
                        throw ParseError.message("unknown flag '\(arg)'")
                    }
                    serve.directory = arg
            }
            i += 1
        }
        if let tlsSpec = common.tlsSpec {
            try ServiceStackTLS.validate(tlsSpec)
        }
        return Self(command: .serve(serve), common: common)
    }

    private static func parseProxy(_ args: [String]) throws -> Self {
        var common = CommonConfig()
        var proxy = ProxyConfig()
        var i = 0
        while i < args.count {
            if let consumed = try parseCommonFlag(args, index: i, into: &common) {
                i += consumed
                continue
            }
            if let consumed = try parseProxyCoreFlag(args, index: i, into: &proxy) {
                i += consumed
                continue
            }
            if let consumed = try parseProxyStaticFlag(args, index: i, into: &proxy) {
                i += consumed
                continue
            }
            if let consumed = try parseProxyRouteFlag(args, index: i, into: &proxy) {
                i += consumed
                continue
            }
            if let consumed = try parseProxyHealthFlag(args, index: i, into: &proxy) {
                i += consumed
                continue
            }
            throw ParseError.message("unknown flag '\(args[i])'")
        }
        guard !proxy.upstreams.isEmpty else {
            throw ParseError.message("proxy requires at least one --to http://host:port")
        }
        if let tlsSpec = common.tlsSpec {
            try ServiceStackTLS.validate(tlsSpec)
        }
        return Self(command: .proxy(proxy), common: common)
    }

    private static func parseCommonFlag(
        _ args: [String], index: Int, into common: inout CommonConfig
    ) throws -> Int? {
        if parseCommonToggle(args[index], into: &common) {
            return 1
        }
        if let consumed = try parseCommonTLSFlag(args, index: index, into: &common) {
            return consumed
        }
        return try parseCommonValueFlag(args, index: index, into: &common)
    }

    private static func parseCommonTLSFlag(
        _ args: [String],
        index: Int,
        into common: inout CommonConfig
    ) throws -> Int? {
        switch args[index] {
            case "--tls-cert":
                common.tlsCertPath = try requireValue(args, after: index, flag: "--tls-cert")
            case "--tls-key":
                common.tlsKeyPath = try requireValue(args, after: index, flag: "--tls-key")
            case "--tls-p12":
                common.tlsPKCS12Path = try requireValue(args, after: index, flag: "--tls-p12")
            case "--tls-pass":
                common.tlsPKCS12Passphrase = try requireValue(
                    args,
                    after: index,
                    flag: "--tls-pass"
                )
            case "--tls-pass-env":
                common.tlsPKCS12PassphraseEnv = try requireValue(
                    args,
                    after: index,
                    flag: "--tls-pass-env"
                )
            default:
                return nil
        }
        return 2
    }

    private static func parseCommonToggle(_ flag: String, into common: inout CommonConfig) -> Bool {
        switch flag {
            case "--cors":
                common.cors = true
            case "--compress":
                common.compress = true
            case "--no-security-headers":
                common.securityHeaders = false
            case "--quiet":
                common.accessLog = false
            case "--max-throughput":
                common.maxThroughput = true
            case "--balanced":
                common.maxThroughput = false
            default:
                return false
        }
        return true
    }

    private static func parseCommonValueFlag(
        _ args: [String], index: Int, into common: inout CommonConfig
    ) throws -> Int? {
        switch args[index] {
            case "--host":
                common.host = try requireValue(args, after: index, flag: "--host")
            case "--port":
                let raw = try requireValue(args, after: index, flag: "--port")
                guard let port = UInt16(raw) else {
                    throw ParseError.message("--port requires a valid TCP port")
                }
                common.port = port
            case "--rate-limit":
                let raw = try requireValue(args, after: index, flag: "--rate-limit")
                guard let limit = Int(raw), limit > 0 else {
                    throw ParseError.message("--rate-limit requires a positive integer")
                }
                common.rateLimitPerSecond = limit
            case "--workers":
                let raw = try requireValue(args, after: index, flag: "--workers")
                guard let count = Int(raw), count > 0 else {
                    throw ParseError.message("--workers requires a positive integer")
                }
                common.workers = count
            case "--processes":
                let raw = try requireValue(args, after: index, flag: "--processes")
                guard let count = Int(raw), count > 0 else {
                    throw ParseError.message("--processes requires a positive integer")
                }
                common.processes = count
            case "--max-body-size":
                let raw = try requireValue(args, after: index, flag: "--max-body-size")
                guard let bytes = Int(raw), bytes > 0 else {
                    throw ParseError.message("--max-body-size requires a positive byte count")
                }
                common.maxBodySize = bytes
            default:
                return nil
        }
        return 2
    }
}
