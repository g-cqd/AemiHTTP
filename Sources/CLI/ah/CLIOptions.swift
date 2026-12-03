//
//  CLIOptions.swift
//  ah
//
//  Zero-dependency argument parser for `ah` (`serve` and `proxy` subcommands).
//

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
        var balancing: LoadBalancerPolicy = .powerOfTwoChoices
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
        "           [--host 127.0.0.1] [--port 8080] [--preserve-host] [--balance p2c|rr]",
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
            let arg = args[i]
            if let consumed = try parseCommonFlag(args, index: i, into: &common) {
                i += consumed
                continue
            }
            switch arg {
                case "--to":
                    i += 1
                    guard i < args.count else {
                        throw ParseError.message("--to requires an upstream URL")
                    }
                    for part in args[i].split(separator: ",") {
                        proxy.upstreams.append(try parseUpstream(String(part)))
                    }
                case "--strip-prefix":
                    i += 1
                    guard i < args.count else {
                        throw ParseError.message("--strip-prefix requires a path")
                    }
                    proxy.stripPrefix = args[i]
                case "--preserve-host":
                    proxy.preserveHost = true
                case "--balance":
                    i += 1
                    guard i < args.count else {
                        throw ParseError.message("--balance requires 'p2c' or 'rr'")
                    }
                    proxy.balancing = args[i] == "rr" ? .roundRobin : .powerOfTwoChoices
                default:
                    throw ParseError.message("unknown flag '\(arg)'")
            }
            i += 1
        }
        guard !proxy.upstreams.isEmpty else {
            throw ParseError.message("proxy requires at least one --to http://host:port")
        }
        return Self(command: .proxy(proxy), common: common)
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
