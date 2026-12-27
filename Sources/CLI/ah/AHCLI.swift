//
//  AHCLI.swift
//  ah
//
//  Standalone CLI (`ah` for AemiHTTP) for kicking off a static/live-reload server or reactive
//  reverse proxy directly from the terminal:
//
//    ah serve [dir] [--host 127.0.0.1] [--port 8080] [--spa] [--autoindex] [--live-reload]
//                   [--workers N] [--max-throughput] [--cors] [--compress] [--rate-limit N]
//
//    ah proxy --to http://host:port[,http://host2:port2] [--strip-prefix /api] [--balance p2c|rr]
//             [--host 127.0.0.1] [--port 8080] [--preserve-host] [--workers N] [--max-throughput]
//

internal import AemiIO
internal import Foundation
internal import HTTPClient
internal import HTTPCore
internal import HTTPProxy
internal import HTTPServer
internal import HTTPTransport

@main
enum AHCLI {
    static func main() async {
        do {
            let rawArgs = Array(CommandLine.arguments.dropFirst())
            let options = try CLIOptions.parse(rawArgs)
            if let processCount = options.common.processes,
                processCount > 1,
                !PreforkWorkerSupervisor.isWorkerProcess
            {
                await runPreforkSupervisor(workerCount: processCount, arguments: rawArgs)
                return
            }
            switch options.command {
                case .help:
                    print(CLIOptions.usage)
                case .version:
                    print(CLIOptions.version)
                case .serve(let serve):
                    try await runServe(serve, common: options.common)
                case .proxy(let proxy):
                    try await runProxy(proxy, common: options.common)
                case .stack(let stack):
                    try await runStack(stack)
                case .inspect(let inspect):
                    try runInspect(inspect)
                case .trust(let trust):
                    try runTrust(trust)
            }
        }
        catch {
            // Print error to stderr via FileHandle.standardError (safe, zero C-pointer `unsafe`).
            let message = "ah: \(error)\n\n\(CLIOptions.usage)\n"
            FileHandle.standardError.write(Data(message.utf8))
            exit(2)
        }
    }

    private static func runServe(
        _ config: CLIOptions.ServeConfig, common: CLIOptions.CommonConfig
    ) async throws {
        var middleware = buildCommonMiddleware(common)
        let liveReload = config.liveReload ? LiveReloadMiddleware() : nil
        if let liveReload {
            middleware.append(liveReload)
        }
        let files = FileResponder(
            root: config.directory,
            precompressed: true,
            autoindex: config.autoindex,
            fallback: config.spa ? "index.html" : nil
        )
        let responder: any HTTPResponder
        if let liveReload {
            let router = Router {
                liveReload.webSocketRoute()
                Route.get("/*path") { req, body, ctx in
                    await files.respond(to: req, body: body, context: ctx)
                }
                Route.get("/") { req, body, ctx in
                    await files.respond(to: req, body: body, context: ctx)
                }
            }
            responder = MiddlewareChain(middleware, terminatingAt: router)
        }
        else {
            responder = MiddlewareChain(middleware, terminatingAt: files)
        }

        let watchTask = startLiveReloadWatcher(directory: config.directory, liveReload: liveReload)
        defer { watchTask?.cancel() }

        let transport = try makeTransport(common)
        let baseLimits: HTTPLimits = common.maxThroughput ? .maximumThroughput : .default
        let limits = baseLimits.bodyLimited(to: common.maxBodySize)
        let server = HTTPServer(transport: transport, responder: responder, limits: limits)
        let scheme = common.tlsSpec != nil ? "https" : "http"
        print(
            "ah serve: \(scheme)://\(common.host):\(common.port) -> \(config.directory)"
                + (config.liveReload ? " (live-reload enabled)" : "")
        )
        try await runWithOptionalRedirect(server: server, common: common)
    }

    private static func runProxy(
        _ config: CLIOptions.ProxyConfig, common: CLIOptions.CommonConfig
    ) async throws {
        var middleware = buildCommonMiddleware(common)
        if !config.extraHeaders.isEmpty {
            middleware.append(
                SecurityHeadersMiddleware(
                    contentTypeOptions: false,
                    frameOptions: nil,
                    referrerPolicy: nil,
                    extraHeaders: config.extraHeaders
                )
            )
        }
        let hostPolicy: ReverseProxyResponder.HostPolicy =
            config.preserveHost ? .preserveIncoming : .rewriteToUpstream
        let trusted: IPPrefixSet = config.trustLoopback ? .loopback : .none
        let dialRetry: Duration = .milliseconds(config.dialRetryMilliseconds)
        let proxy = ReverseProxyResponder(
            upstreams: config.upstreams,
            balancing: config.balancing,
            hostPolicy: hostPolicy,
            stripPathPrefix: config.stripPrefix,
            trustedProxies: trusted,
            resolveOverrides: config.resolveOverrides,
            dialRetryDuration: dialRetry
        )
        let pathRoutes = config.pathRoutes.map { spec in
            let routePolicy: ReverseProxyResponder.HostPolicy =
                if let preserve = spec.preserveHost {
                    preserve ? .preserveIncoming : .rewriteToUpstream
                }
                else {
                    hostPolicy
                }
            return StaticOrProxyResponder.PrefixRoute(
                prefix: spec.prefix,
                exact: spec.exact,
                proxy: ReverseProxyResponder(
                    upstreams: spec.upstreams,
                    balancing: config.balancing,
                    hostPolicy: routePolicy,
                    trustedProxies: trusted,
                    resolveOverrides: config.resolveOverrides,
                    dialRetryDuration: dialRetry
                )
            )
        }
        let acceptRoutes = config.acceptRoutes.map { spec in
            StaticOrProxyResponder.AcceptRoute(
                mediaType: spec.mediaType,
                excludedPrefixes: config.acceptExcludePrefixes,
                proxy: ReverseProxyResponder(
                    upstreams: spec.upstreams,
                    balancing: config.balancing,
                    hostPolicy: hostPolicy,
                    trustedProxies: trusted,
                    resolveOverrides: config.resolveOverrides,
                    dialRetryDuration: dialRetry
                )
            )
        }
        let core: any HTTPResponder =
            if config.staticDir != nil || !pathRoutes.isEmpty || !acceptRoutes.isEmpty {
                StaticOrProxyResponder(
                    staticFiles: config.staticDir.map {
                        FileResponder(
                            root: $0,
                            precompressed: true,
                            customMIMETypes: config.customMIMETypes
                        )
                    },
                    proxy: proxy,
                    pathRoutes: pathRoutes,
                    acceptRoutes: acceptRoutes,
                    alwaysProxyPrefixes: config.proxyPrefixes,
                    fallbackProxyPrefixes: config.fallbackPrefixes,
                    notFoundPage: config.staticDir.flatMap { staticDir in
                        config.notFoundFile.map {
                            FileResponder(
                                root: staticDir,
                                precompressed: true,
                                notFoundFile: $0,
                                customMIMETypes: config.customMIMETypes
                            )
                        }
                    }
                )
            }
            else {
                proxy
            }
        let responder = MiddlewareChain(middleware, terminatingAt: core)
        let transport = try makeTransport(common)
        let baseLimits: HTTPLimits = common.maxThroughput ? .maximumThroughput : .default
        let limits = baseLimits.bodyLimited(to: common.maxBodySize)
        let server = HTTPServer(transport: transport, responder: responder, limits: limits)
        let targets = config.upstreams.map { "\($0.scheme)://\($0.authority)" }
            .joined(separator: ", ")
        let staticLabel = config.staticDir.map { "static=\($0) + " } ?? ""
        let scheme = common.tlsSpec != nil ? "https" : "http"
        print("ah proxy: \(scheme)://\(common.host):\(common.port) -> \(staticLabel)[\(targets)]")

        let healthTask: Task<Void, Never>? =
            if let healthPath = config.healthPath {
                Task {
                    await proxy.runHealthChecks(
                        ActiveHealthCheck(
                            path: healthPath,
                            interval: .seconds(config.healthIntervalSeconds),
                            timeout: .seconds(config.healthTimeoutSeconds)
                        )
                    )
                }
            }
            else {
                nil
            }
        defer { healthTask?.cancel() }

        try await runWithOptionalRedirect(server: server, common: common)
    }

    private static func buildCommonMiddleware(
        _ common: CLIOptions.CommonConfig
    ) -> [any HTTPMiddleware] {
        var list: [any HTTPMiddleware] = [
            DateHeaderMiddleware(), ServerHeaderMiddleware("ah")
        ]
        if common.accessLog {
            list.append(AccessLogMiddleware { line in print(line) })
        }
        if common.securityHeaders {
            list.append(SecurityHeadersMiddleware())
        }
        if common.cors {
            list.append(CORSMiddleware())
        }
        if let rpm = common.rateLimitPerSecond {
            let limiter = RateLimitMiddleware(
                limit: rpm,
                per: .seconds(1),
                emitRateLimitHeaders: true
            )
            list.append(limiter)
        }
        if common.compress {
            list.append(CompressionMiddleware())
        }
        return list
    }

    private static func runTrust(_ config: CLIOptions.TrustConfig) throws {
        let dir =
            config.caDirectory.map(URL.init(fileURLWithPath:))
            ?? LocalAuthority.defaultDirectory
        let authority = LocalAuthority(directory: dir)
        if config.printPathOnly {
            let root = try authority.ensureRootCA()
            print(root.certificatePath)
            return
        }
        let root = try authority.installRootTrust()
        print("ah trust: installed local root CA into System keychain: \(root.certificatePath)")
    }

    private static func runWithOptionalRedirect(
        server: HTTPServer<ContinuousClock>,
        common: CLIOptions.CommonConfig
    ) async throws {
        var redirectServer: HTTPServer<ContinuousClock>?
        var redirectTask: Task<Void, Never>?
        if let redirectPort = common.redirectHTTPPort, common.tlsSpec != nil {
            let transport = try ServiceStackTLS.makeTransport(
                host: common.host,
                port: redirectPort,
                tls: nil
            )
            let rs = HTTPServer(
                transport: transport,
                responder: HTTPSRedirectResponder(httpsPort: common.port)
            )
            redirectServer = rs
            redirectTask = Task { _ = try? await rs.run() }
            print(
                "ah redirect: http://\(common.host):\(redirectPort) -> https://\(common.host):\(common.port)"
            )
        }
        do {
            try await server.run()
        }
        catch {
            if let redirectServer {
                await redirectServer.shutdown(within: .seconds(2))
                redirectTask?.cancel()
            }
            throw error
        }
        if let redirectServer {
            await redirectServer.shutdown(within: .seconds(2))
            redirectTask?.cancel()
        }
    }

    private static func makeTransport(
        _ common: CLIOptions.CommonConfig
    ) throws -> any ServerTransport {
        try ServiceStackTLS.makeTransport(
            host: common.host,
            port: common.port,
            tls: common.tlsSpec,
            reusePort: PreforkWorkerSupervisor.isWorkerProcess
                || (common.processes ?? 1) > 1,
            eventLoopCount: common.workers,
            performanceProfile: common.maxThroughput ? .maximumThroughput : .balanced
        )
    }

    private static func startLiveReloadWatcher(
        directory: String, liveReload: LiveReloadMiddleware?
    ) -> Task<Void, Never>? {
        guard let liveReload else {
            return nil
        }
        #if os(macOS)
            return Task {
                let watcher = FileWatcher(latency: 0.08)
                await watcher.watchDirectory(directory)
                for await event in watcher.events {
                    if case .fileChanged(let path) = event {
                        liveReload.notifyReload(changedPath: path)
                    }
                    else if case .directoryChanged(let path) = event {
                        liveReload.notifyReload(changedPath: path)
                    }
                }
            }
        #else
            return nil
        #endif
    }
}
