//
//  CLIOptions+Proxy.swift
//  ah
//
//  Proxy and upstream flag parsing helpers split out of ``CLIOptions`` to keep file lengths concise.
//

internal import Foundation
internal import HTTPCore
internal import HTTPProxy

extension CLIOptions {
    static func parseProxyCoreFlag(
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
            case "--resolve":
                let raw = try requireValue(args, after: index, flag: "--resolve")
                guard let eq = raw.firstIndex(of: "=") else {
                    throw ParseError.message("--resolve requires host[:port]=address")
                }
                let key = String(raw[..<eq])
                let address = String(raw[raw.index(after: eq)...])
                guard !key.isEmpty, !address.isEmpty else {
                    throw ParseError.message("--resolve requires host[:port]=address")
                }
                proxy.resolveOverrides[key] = address
                return 2
            default:
                return nil
        }
    }

    static func parseProxyStaticFlag(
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
                proxy.proxyPrefixes.append(
                    try requireValue(args, after: index, flag: "--proxy-prefix")
                )
                return 2
            case "--fallback-prefix":
                proxy.fallbackPrefixes.append(
                    try requireValue(args, after: index, flag: "--fallback-prefix")
                )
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

    static func parseProxyRouteFlag(
        _ args: [String], index: Int, into proxy: inout ProxyConfig
    ) throws -> Int? {
        switch args[index] {
            case "--route", "--route-exact", "--route-preserve-host", "--route-rewrite-host":
                let flag = args[index]
                let raw = try requireValue(args, after: index, flag: flag)
                guard let eq = raw.firstIndex(of: "=") else {
                    throw ParseError.message("\(flag) requires /path=http://host:port[,...]")
                }
                let prefix = String(raw[..<eq])
                let upstreams = try raw[raw.index(after: eq)...]
                    .split(separator: ",")
                    .map { try parseUpstream(String($0)) }
                guard !upstreams.isEmpty else {
                    throw ParseError.message("\(flag) requires at least one upstream URL")
                }
                let preserveOverride: Bool? =
                    switch flag {
                        case "--route-preserve-host":
                            true
                        case "--route-rewrite-host":
                            false
                        default:
                            nil
                    }
                proxy.pathRoutes.append(
                    PathRouteSpec(
                        prefix: prefix,
                        exact: flag == "--route-exact",
                        upstreams: upstreams,
                        preserveHost: preserveOverride
                    )
                )
                return 2
            case "--accept-route":
                let raw = try requireValue(args, after: index, flag: "--accept-route")
                guard let eq = raw.firstIndex(of: "=") else {
                    throw ParseError.message(
                        "--accept-route requires media/type=http://host:port[,...]"
                    )
                }
                let mediaType = String(raw[..<eq])
                let upstreams = try raw[raw.index(after: eq)...]
                    .split(separator: ",")
                    .map { try parseUpstream(String($0)) }
                guard !upstreams.isEmpty else {
                    throw ParseError.message("--accept-route requires at least one upstream URL")
                }
                proxy.acceptRoutes.append(
                    AcceptRouteSpec(mediaType: mediaType, upstreams: upstreams)
                )
                return 2
            default:
                return nil
        }
    }

    static func parseProxyHealthFlag(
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
            case "--dial-retry-ms":
                let raw = try requireValue(args, after: index, flag: "--dial-retry-ms")
                guard let ms = Int(raw), ms >= 0 else {
                    throw ParseError.message("--dial-retry-ms requires non-negative milliseconds")
                }
                proxy.dialRetryMilliseconds = ms
                return 2
            default:
                return nil
        }
    }

    static func parseUpstream(_ raw: String) throws -> ProxyUpstream {
        do {
            return try ServiceStackBuilder.parseUpstream(raw)
        }
        catch {
            throw ParseError.message("\(error)")
        }
    }
}
