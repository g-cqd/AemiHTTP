//
//  AHDemoCLI.swift
//  ah-demo
//
//  Runnable showcase CLI exposing all 4 production-grade `HTTPDemos` server profiles:
//    ah-demo api      [--host 127.0.0.1] [--port 8080] [--secret-env AH_DEMO_JWT_SECRET]
//    ah-demo realtime [--host 127.0.0.1] [--port 8080] [--allow-origin https://app.example]
//    ah-demo edge     --root ./public --upstream http://127.0.0.1:9001 [--upstream ...]
//    ah-demo files    --root ./public [--host 127.0.0.1] [--port 8080] [--spa] [--dev-tls]
//

internal import Crypto
internal import Foundation
internal import HTTPAuth
internal import HTTPDemos
internal import HTTPObservability
internal import HTTPProxy
internal import HTTPServer
internal import HTTPTransport

@main
enum AHDemoCLI {
    private static let usage = [
        "ah-demo — Production-grade AemiHTTP showcase servers",
        "",
        "Usage:",
        "  ah-demo api      [--host 127.0.0.1] [--port 8080] [--secret-env AH_DEMO_JWT_SECRET]",
        "  ah-demo realtime [--host 127.0.0.1] [--port 8080] [--allow-origin <origin>]",
        "  ah-demo edge     --root <dir> --upstream <url> [--host 127.0.0.1] [--port 8080]",
        "  ah-demo files    --root <dir> [--host 127.0.0.1] [--port 8080] [--spa] [--dev-tls]"
    ]
    .joined(separator: "\n")

    static func main() async {
        do {
            let args = Array(CommandLine.arguments.dropFirst())
            guard let command = args.first, command != "--help", command != "-h" else {
                print(usage)
                return
            }
            let rest = Array(args.dropFirst())
            let host = option("--host", in: rest) ?? "127.0.0.1"
            let port = try parsePort(option("--port", in: rest) ?? "8080")
            let (responder, tls, banner) = try buildProfile(command, args: rest, host: host)
            let config = StaticFilesAndTLSDemo.transportConfiguration(
                host: host, port: port, tls: tls
            )
            let server = HTTPServer(
                transport: try TransportFactory.make(config), responder: responder
            )
            let scheme = tls == nil ? "http" : "https"
            print("ah-demo \(command): \(scheme)://\(host):\(port) \(banner)")
            try await server.run()
        }
        catch {
            let message = "ah-demo: \(error)\n\n\(usage)\n"
            FileHandle.standardError.write(Data(message.utf8))
            exit(2)
        }
    }

    private static func buildProfile(
        _ command: String,
        args: [String],
        host: String
    ) throws -> (any HTTPResponder, TransportTLS?, String) {
        switch command {
            case "api":
                return buildAPI(args)
            case "realtime":
                let origins = Set(allOptions("--allow-origin", in: args))
                let demo = RealtimeHubDemo(allowedOrigins: origins)
                return (demo.responder, nil, "(/ws, /events, POST /publish, /healthz)")
            case "edge":
                return try buildEdge(args)
            case "files":
                return try buildFiles(args, host: host)
            default:
                throw DemoCLIError.unknownCommand(command)
        }
    }

    private static func buildAPI(_ args: [String]) -> (any HTTPResponder, TransportTLS?, String) {
        let secretEnv = option("--secret-env", in: args) ?? "AH_DEMO_JWT_SECRET"
        let key: JWT.Key
        if let raw = ProcessInfo.processInfo.environment[secretEnv],
            let configured = JWT.Key.hs256(secret: Array(raw.utf8))
        {
            key = configured
        }
        else {
            key = .hs256(SymmetricKey(size: .bits256))
            print(
                "ah-demo api: \(secretEnv) unset or < 32 bytes; using ephemeral 256-bit HS256 key"
            )
        }
        let demo = HardenedAPIDemo(configuration: .init(jwtKey: key))
        demo.exporter.bootstrap()
        return (demo.responder, nil, "(/healthz, /readyz, /metrics, /v1/me, /v1/items)")
    }

    private static func buildEdge(
        _ args: [String]
    ) throws -> (any HTTPResponder, TransportTLS?, String) {
        guard let root = option("--root", in: args) else {
            throw DemoCLIError.missingOption("--root")
        }
        let upstreamURLs = allOptions("--upstream", in: args)
        guard !upstreamURLs.isEmpty else {
            throw DemoCLIError.missingOption("--upstream")
        }
        let upstreams = try upstreamURLs.map(Self.parseUpstream)
        let demo = EdgeGatewayDemo(staticRoot: root, upstreams: upstreams)
        return (demo.responder, nil, "(static=\(root), upstreams=\(upstreams.count))")
    }

    private static func buildFiles(
        _ args: [String], host: String
    ) throws -> (any HTTPResponder, TransportTLS?, String) {
        guard let root = option("--root", in: args) else {
            throw DemoCLIError.missingOption("--root")
        }
        let spa = args.contains("--spa") ? "index.html" : nil
        let tls: TransportTLS? =
            args.contains("--dev-tls") ? try DevTLSIdentity.selfSigned(commonName: host) : nil
        let demo = StaticFilesAndTLSDemo(rootDirectory: root, spaFallback: spa)
        return (demo.responder, tls, "(root=\(root))")
    }

    private static func option(_ flag: String, in args: [String]) -> String? {
        guard let idx = args.firstIndex(of: flag), idx + 1 < args.count else {
            return nil
        }
        return args[idx + 1]
    }

    private static func allOptions(_ flag: String, in args: [String]) -> [String] {
        var result: [String] = []
        var i = 0
        while i + 1 < args.count {
            if args[i] == flag {
                result.append(args[i + 1])
                i += 2
            }
            else {
                i += 1
            }
        }
        return result
    }

    private static func parseUpstream(_ raw: String) throws -> ProxyUpstream {
        guard let components = URLComponents(string: raw),
            let scheme = components.scheme?.lowercased(),
            scheme == "http" || scheme == "https",
            let host = components.host, !host.isEmpty
        else {
            throw DemoCLIError.invalidOption("--upstream", raw)
        }
        let defaultPort = scheme == "https" ? 443 : 80
        guard let port = UInt16(exactly: components.port ?? defaultPort) else {
            throw DemoCLIError.invalidOption("--upstream", raw)
        }
        return ProxyUpstream(scheme: scheme, host: host, port: port, pathPrefix: components.path)
    }

    private static func parsePort(_ raw: String) throws -> UInt16 {
        guard let port = UInt16(raw) else {
            throw DemoCLIError.invalidOption("--port", raw)
        }
        return port
    }
}
