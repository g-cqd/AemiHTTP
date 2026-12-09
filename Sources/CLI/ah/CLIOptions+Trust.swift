//
//  CLIOptions+Trust.swift
//  ah
//
//  CLI flag parsing for `ah trust` and common TLS / HTTP-redirect flags.
//

internal import HTTPProxy

extension CLIOptions {
    static func parseTrust(_ args: [String]) throws -> Self {
        var config = TrustConfig()
        var index = 0
        while index < args.count {
            switch args[index] {
                case "--ca-dir":
                    config.caDirectory = try requireValue(args, after: index, flag: "--ca-dir")
                    index += 2
                case "--print-path":
                    config.printPathOnly = true
                    index += 1
                case "-h", "--help":
                    return Self(command: .help, common: CommonConfig())
                default:
                    throw ParseError.message("unknown flag '\(args[index])' for trust")
            }
        }
        return Self(command: .trust(config), common: CommonConfig())
    }

    static func validateCommonTLS(_ common: CommonConfig) throws {
        if let tlsSpec = common.tlsSpec {
            try ServiceStackTLS.validate(tlsSpec)
        }
        else if common.redirectHTTPPort != nil {
            throw ParseError.message(
                "--redirect-http requires a TLS option (--tls-cert/--tls-p12/--tls-local)"
            )
        }
    }

    static func parseCommonTLSFlag(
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
            case "--tls-local":
                let raw = try requireValue(args, after: index, flag: "--tls-local")
                common.tlsLocalHosts = raw.split(separator: ",").map(String.init)
            case "--ca-dir":
                common.tlsLocalCADirectory = try requireValue(args, after: index, flag: "--ca-dir")
            case "--redirect-http":
                let raw = try requireValue(args, after: index, flag: "--redirect-http")
                guard let port = UInt16(raw) else {
                    throw ParseError.message("--redirect-http requires a valid port number")
                }
                common.redirectHTTPPort = port
            default:
                return nil
        }
        return 2
    }

    static func parseCommonToggle(_ flag: String, into common: inout CommonConfig) -> Bool {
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
}
