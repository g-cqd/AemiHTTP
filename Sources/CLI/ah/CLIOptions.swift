//
//  CLIOptions.swift
//  ah
//
//  Zero-dependency argument parser for `ah` (`serve` and `proxy` subcommands).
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
        var maxThroughput = true
    }

    struct ServeConfig: Sendable {
        var directory = "."
        var spa = false
        var autoindex = false
        var liveReload = false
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
        var customMIMETypes: [String: String] = [:]
        var extraHeaders: [HTTPField] = []
        var healthPath: String?
        var healthIntervalSeconds = 10
        var healthTimeoutSeconds = 3
    }

    enum Command: Sendable {
        case help
        case serve(ServeConfig)
        case proxy(ProxyConfig)
    }

    let command: Command
    let common: CommonConfig

    static let usage = [
        "Usage:",
        "  ah serve [dir] [--host 127.0.0.1] [--port 8080] [--spa] [--autoindex] [--live-reload]",
        "                 [--workers N] [--max-throughput] [--cors] [--compress] [--rate-limit N]",
        "                 [--no-security-headers] [--quiet]",
        "  ah proxy --to http://host:port[,http://host2:port2] [--strip-prefix /api]",
        "           [--host 127.0.0.1] [--port 8080] [--preserve-host] [--trust-loopback]",
        "           [--balance p2c|rr] [--health-path /healthz] [--health-interval 10]",
        "           [--static-dir <dir>] [--not-found-file 404.html]",
        "           [--proxy-prefix /api] [--fallback-prefix /docs]",
        "           [--mime pathOrExt=type] [--header 'Name: Value']",
        "           [--workers N] [--max-throughput] [--cors] [--compress] [--rate-limit N]",
        "           [--no-security-headers] [--quiet]"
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
            default:
                throw ParseError.message("unknown subcommand '\(first)'")
        }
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
            if let consumed = try parseProxyHealthFlag(args, index: i, into: &proxy) {
                i += consumed
                continue
            }
            throw ParseError.message("unknown flag '\(args[i])'")
        }
        guard !proxy.upstreams.isEmpty else {
            throw ParseError.message("proxy requires at least one --to http://host:port")
        }
        return Self(command: .proxy(proxy), common: common)
    }

    private static func requireValue(
        _ args: [String], after index: Int, flag: String
    ) throws -> String {
        guard index + 1 < args.count else {
            throw ParseError.message("\(flag) requires a value")
        }
        return args[index + 1]
    }

    private static func parseProxyCoreFlag(
        _ args: [String], index: Int, into proxy: inout ProxyConfig
    ) throws -> Int? {
        switch args[index] {
            case "--to":
                let raw = try requireValue(args, after: index, flag: "--to")
                for part in raw.split(separator: ",") {
                    proxy.upstreams.append(try parseUpstream(String(part)))
                }
                return 2
            case "--strip-prefix":
                proxy.stripPrefix = try requireValue(args, after: index, flag: "--strip-prefix")
                return 2
            case "--preserve-host":
                proxy.preserveHost = true
                return 1
            case "--trust-loopback":
                proxy.trustLoopback = true
                return 1
            case "--balance":
                let val = try requireValue(args, after: index, flag: "--balance")
                proxy.balancing = val == "rr" ? .roundRobin : .powerOfTwoChoices
                return 2
            default:
                return nil
        }
    }

    private static func parseProxyStaticFlag(
        _ args: [String], index: Int, into proxy: inout ProxyConfig
    ) throws -> Int? {
        switch args[index] {
            case "--static-dir":
                proxy.staticDir = try requireValue(args, after: index, flag: "--static-dir")
                return 2
            case "--not-found-file":
                proxy.notFoundFile = try requireValue(args, after: index, flag: "--not-found-file")
                return 2
            case "--proxy-prefix":
                let prefix = try requireValue(args, after: index, flag: "--proxy-prefix")
                proxy.proxyPrefixes.append(prefix)
                return 2
            case "--fallback-prefix":
                let prefix = try requireValue(args, after: index, flag: "--fallback-prefix")
                proxy.fallbackPrefixes.append(prefix)
                return 2
            case "--mime":
                let raw = try requireValue(args, after: index, flag: "--mime")
                guard let eq = raw.firstIndex(of: "=") else {
                    throw ParseError.message("--mime requires pathOrExt=mime/type")
                }
                proxy.customMIMETypes[String(raw[..<eq])] = String(raw[raw.index(after: eq)...])
                return 2
            case "--header":
                let raw = try requireValue(args, after: index, flag: "--header")
                guard let colon = raw.firstIndex(of: ":") else {
                    throw ParseError.message("--header requires 'Name: Value'")
                }
                let name = String(raw[..<colon]).trimmingCharacters(in: .whitespaces)
                let value = String(raw[raw.index(after: colon)...])
                    .trimmingCharacters(in: .whitespaces)
                guard let fieldName = HTTPFieldName(name),
                    let field = HTTPField(name: fieldName, value: value)
                else { throw ParseError.message("invalid HTTP header '\(raw)'") }
                proxy.extraHeaders.append(field)
                return 2
            default:
                return nil
        }
    }

    private static func parseProxyHealthFlag(
        _ args: [String], index: Int, into proxy: inout ProxyConfig
    ) throws -> Int? {
        switch args[index] {
            case "--health-path":
                proxy.healthPath = try requireValue(args, after: index, flag: "--health-path")
                return 2
            case "--health-interval":
                let raw = try requireValue(args, after: index, flag: "--health-interval")
                guard let secs = Int(raw), secs > 0 else {
                    throw ParseError.message("--health-interval requires positive seconds")
                }
                proxy.healthIntervalSeconds = secs
                return 2
            case "--health-timeout":
                let raw = try requireValue(args, after: index, flag: "--health-timeout")
                guard let secs = Int(raw), secs > 0 else {
                    throw ParseError.message("--health-timeout requires positive seconds")
                }
                proxy.healthTimeoutSeconds = secs
                return 2
            default:
                return nil
        }
    }

    private static func parseCommonFlag(
        _ args: [String], index: Int, into common: inout CommonConfig
    ) throws -> Int? {
        if parseCommonToggle(args[index], into: &common) {
            return 1
        }
        return try parseCommonValueFlag(args, index: index, into: &common)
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
                guard index + 1 < args.count else {
                    throw ParseError.message("--host requires a value")
                }
                common.host = args[index + 1]
            case "--port":
                guard index + 1 < args.count, let port = UInt16(args[index + 1]) else {
                    throw ParseError.message("--port requires a valid TCP port")
                }
                common.port = port
            case "--rate-limit":
                guard index + 1 < args.count, let limit = Int(args[index + 1]), limit > 0 else {
                    throw ParseError.message("--rate-limit requires a positive integer")
                }
                common.rateLimitPerSecond = limit
            case "--workers":
                guard index + 1 < args.count, let count = Int(args[index + 1]), count > 0 else {
                    throw ParseError.message("--workers requires a positive integer")
                }
                common.workers = count
            default:
                return nil
        }
        return 2
    }

    private static func parseUpstream(_ raw: String) throws -> ProxyUpstream {
        let scheme: String
        let rest: Substring
        if raw.hasPrefix("https://") {
            scheme = "https"
            rest = raw.dropFirst(8)
        }
        else if raw.hasPrefix("http://") {
            scheme = "http"
            rest = raw.dropFirst(7)
        }
        else {
            throw ParseError.message("upstream must start with http:// or https://: \(raw)")
        }
        let authorityEnd = rest.firstIndex(of: "/") ?? rest.endIndex
        let authority = rest[..<authorityEnd]
        let prefix = authorityEnd < rest.endIndex ? String(rest[authorityEnd...]) : ""
        let defaultPort: UInt16 = scheme == "https" ? 443 : 80
        if let colon = authority.lastIndex(of: ":"), !authority.hasSuffix("]") {
            guard let port = UInt16(authority[authority.index(after: colon)...]) else {
                throw ParseError.message("invalid upstream port in \(raw)")
            }
            return ProxyUpstream(
                scheme: scheme,
                host: String(authority[..<colon]),
                port: port,
                pathPrefix: prefix
            )
        }
        return ProxyUpstream(
            scheme: scheme, host: String(authority), port: defaultPort, pathPrefix: prefix
        )
    }
}
