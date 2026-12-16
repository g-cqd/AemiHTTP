//
//  HTTPDExample.swift
//  httpd-example
//
//  A runnable example server — the library's end-to-end deliverable. It selects one of the four
//  transport backbones, wires its routes through the result-builder ``Router`` DSL behind a middleware
//  chain (metrics, gzip, security headers, CORS, conditional GET, Range), and serves HTTP/1.1 and
//  HTTP/2 cleartext (h2c, prior knowledge) on the same port — the server sniffs the protocol — plus
//  HTTP/3 when run with `tls`: on the portable QUIC stack by default (any platform, Linux included,
//  ADR 0019), or on Network.framework's QUIC on Apple platforms with `HTTPD_QUIC=network`, on the
//  same port number over UDP.
//
//  Usage:
//    swift run httpd-example [port] [backbone] [tls]
//      port      — TCP port to bind (default 8080)
//      backbone  — networkFramework | posixKqueue | posixDispatch | swiftSystem
//                  (default: the event-driven `recommended` — posixKqueue on Darwin / posixEpoll on Linux)
//
//  Then, in another shell:
//    curl -v --http1.1 http://127.0.0.1:8080/
//    curl -v http://127.0.0.1:8080/hello/world          # a :name path parameter
//    curl -v --range 0-31 http://127.0.0.1:8080/large   # 206 Partial Content (RangeMiddleware)
//    curl -v http://127.0.0.1:8080/metrics              # the HTTPMetrics seam
//    curl -v --http2-prior-knowledge --data 'ping' http://127.0.0.1:8080/echo
//    curl -v -H 'Accept: text/html' http://127.0.0.1:8080/negotiate  # content negotiation (§12.5)
//

import Foundation
import HTTPCore
import HTTPQUIC
import HTTPServer
import HTTPTLS
import HTTPTransport
import Synchronization
import WebSocket

#if canImport(Glibc)
    import Glibc  // signal()/getpid() — on Darwin these come via Foundation's re-export
#elseif canImport(Musl)
    import Musl
#endif

@main
enum HTTPDExample {
    static func main() async throws {
        // Prefork: HTTPD_WORKERS=N makes this the supervisor (it forks N fresh worker processes and
        // never returns); each worker re-enters here with HTTPD_WORKER set and serves with
        // SO_REUSEPORT so the kernel load-balances across them. POSIX backbones only.
        if !Prefork.isWorker, let workers = Prefork.workerCount {
            Prefork.supervise(workers: workers)
        }
        // HTTPD_EXEC_CALIBRATE=1 re-derives `ExecutionTopology.cpuIterations` on this machine and
        // exits without binding anything (audit CR-F7 / ADR 0007).
        if ProcessInfo.processInfo.environment["HTTPD_EXEC_CALIBRATE"] == "1" {
            ExecutionTopology.calibrate()
            return
        }
        let port = parsePort()
        let backbone = parseBackbone()
        let tls = makeTLS()
        // HTTPD_HOST overrides the loopback default (e.g. 0.0.0.0 when the example serves a
        // container/VM whose peers are not on the same network namespace — the local Autobahn
        // verification and any non-host-network docker run need it). Loopback stays the default so
        // a bare local run never exposes a listener.
        let host = ProcessInfo.processInfo.environment["HTTPD_HOST"] ?? "127.0.0.1"
        let env = ProcessInfo.processInfo.environment
        let eventLoops = env["HTTPD_EVENT_LOOPS"].flatMap(Int.init)
        let perfProfile: TransportPerformanceProfile =
            env["HTTPD_BALANCED"] == "1" ? .balanced : .maximumThroughput
        let configuration = TransportConfiguration(
            host: host,
            port: port,
            backbone: backbone,
            tls: tls,
            reusePort: Prefork.isWorker,
            eventLoopCount: eventLoops,
            performanceProfile: perfProfile
        )
        // A middleware chain (outermost first) wraps the responder — reorder/replace/add freely.
        // HTTPD_QUIET drops the per-request access-log `print` (it dominates under load) — the fair
        // posture for the Bench/ comparison against logging-off reference servers.
        let quiet = ProcessInfo.processInfo.environment["HTTPD_QUIET"] != nil
        let metrics = ExampleMetrics()  // the HTTPMetrics seam, surfaced at GET /metrics below
        // HTTPD_PROFILE=floor strips the chain to the router alone — the apples-to-apples posture for
        // the comparative benchmark, where every peer runs a framework-floor handler. The default is,
        // and stays, the full shipped stack; see ``BenchmarkProfile`` for why both are measured.
        let profile = BenchmarkProfile.current
        let router = makeRouter(metrics: metrics)
        let responder = profile.makeResponder(router: router, metrics: metrics, quiet: quiet)
        // HTTP/3 (RFC 9114): with a TLS identity, run a QUIC transport alongside the TCP one (h3 needs
        // QUIC/TLS); the server advertises it via Alt-Svc (RFC 7838) on the h1/h2 responses so a
        // browser upgrades to h3 on the next request.
        let quicTransport = tls != nil ? try makeQUICTransport(configuration) : nil
        let server = HTTPServer(
            transport: try TransportFactory.make(configuration),
            responder: responder,
            quicTransport: quicTransport,
            limits: makeLimits(),
            // HTTPD_HANDLER_EXEC selects where handlers run (audit CR-F7 / ADR 0007); `.inline` —
            // the shipped default — when unset.
            handlerExecution: ExecutionTopology.policy()
        )

        // The address actually bound (`HTTPD_HOST`), not a hard-coded loopback: an operator copies this line.
        // IPv6 literals need brackets.
        let shownHost = host.contains(":") ? "[\(host)]" : host

        if profile == .floor {
            // Announced on every path (worker included) so a benchmark log proves which stack was
            // measured — the confound that made every previous comparative round unreadable.
            print("httpd-example: PROFILE=floor — router only, no middleware (benchmark posture)")
        }
        if Prefork.isWorker {
            print("httpd-example: worker \(getpid()) serving on \(port) via \(backbone.rawValue)")
        }
        else if tls == nil {
            print(
                "httpd-example: serving HTTP/1.1 + HTTP/2 (h2c) on http://\(shownHost):\(port) "
                    + "via \(backbone.rawValue)"
            )
            let curlLine =
                "httpd-example: try  curl -v --http2-prior-knowledge http://\(shownHost):\(port)/"
            print(curlLine)
        }
        else {
            print(
                "httpd-example: serving HTTP/1.1 + HTTP/2 + HTTP/3 over TLS (ALPN + Alt-Svc) on "
                    + "https://\(shownHost):\(port) via \(backbone.rawValue)"
            )
            print("httpd-example: curl -vk --http2 https://\(shownHost):\(port)/  (h3: a browser)")
        }
        // Graceful shutdown: SIGTERM/SIGINT stop accepting and drain in-flight connections before the
        // process exits. The prefork master forwards SIGTERM to workers via killpg (Prefork.swift), so
        // each worker drains cleanly; a standalone run drains directly.
        let signalSources = installGracefulShutdown(server)
        defer {
            for source in signalSources { source.cancel() }
        }
        do {
            try await server.run()
        }
        catch {
            print("httpd-example: stopped — \(error)")
        }
    }

    // MARK: Lifecycle

    /// Installs SIGTERM/SIGINT → graceful shutdown, returning the dispatch sources to keep alive.
    ///
    /// The worker (or a standalone run) drains in-flight connections before exiting; the prefork master
    /// already forwards SIGTERM to workers via `killpg` (``Prefork``), so each worker shuts down cleanly.
    private static func installGracefulShutdown(
        _ server: HTTPServer<ContinuousClock>
    ) -> [any DispatchSourceSignal] {
        [SIGTERM, SIGINT]
            .map { number in
                // Disable the default terminate disposition; the dispatch source handles the signal.
                signal(number, SIG_IGN)
                let source = DispatchSource.makeSignalSource(signal: number, queue: .global())
                source.setEventHandler {
                    print("httpd-example: signal \(number) — graceful shutdown")
                    Task { await server.shutdown() }
                }
                source.resume()
                return source
            }
    }

    // MARK: Routing (the result-builder DSL)

    /// Builds the route table with the ``Router`` DSL — the real routing surface, replacing the old
    /// hand-written switch.
    ///
    /// Demonstrates static routes, a `:name` path parameter, a body echo, and surfacing the metrics
    /// seam. `HEAD` is served by the matching `GET` (RFC 9110 §9.3.2); an unknown path is 404 and a
    /// known path with the wrong method is 405 — both folded by the router.
    private static func makeRouter(metrics: ExampleMetrics) -> Router {
        // The comparative-benchmark bodies are built ONCE and captured, because that is what every
        // peer server in `Benchmarking/Bench/` does (hyper: a `LazyLock<Bytes>` cloned by refcount;
        // Go: a `strings.Repeat` captured by the handler; Bun/Hummingbird/Vapor: a module constant).
        // Building them per request — which `/payload` and `/json` previously did — charged this
        // server an allocation and a 1 KiB copy that no peer paid, on the exact routes the
        // comparison reports. See `Benchmarking/Bench/RESULTS.md`.
        let plaintext = Array(BenchmarkParity.plaintextBody.utf8)
        let json = Array(BenchmarkParity.jsonBody.utf8)
        let payload = Array(BenchmarkParity.payloadBody.utf8)
        return Router {
            Route.get("/") { _, _, _ in
                .text("Hello from a from-scratch, NIO-free HTTP/1.1 + HTTP/2 + HTTP/3 server.\n")
            }
            Route.get("/health") { _, _, _ in .text("OK\n") }
            // The framework-floor benchmark route. `/` cannot serve that purpose: every server in the
            // comparison answers it with its own name, so the field returns DIFFERENT BYTES there and
            // the byte-equivalence gate rejects it. `/plaintext` is identical on every server.
            Route.get("/plaintext") { _, _, _ in BenchmarkParity.text(plaintext) }
            // JSON serialization (the comparative-benchmark `/json` scenario): a small object encoded
            // to `application/json`.
            Route.get("/json") { _, _, _ in .json(json) }
            // ~1 KiB of compressible text (the `/payload` scenario): 32 × 32 B = 1024 B, mirroring the
            // other benchmark servers byte-for-byte (a body worth gzipping).
            Route.get("/payload") { _, _, _ in BenchmarkParity.text(payload) }
            // A `:name` path parameter (RFC 3986 §3.3) plus an optional `?greeting=` query parameter.
            Route.get("/hello/:name") { request, _, context in
                let greeting = request.query["greeting"] ?? "Hello"
                return .text("\(greeting), \(context.parameters["name"] ?? "world")!\n")
            }
            // A large, compressible, range-able body — exercises CompressionMiddleware (curl
            // --compressed) and RangeMiddleware (curl -r 0-31 → 206 Partial Content).
            Route.get("/large") { _, _, _ in
                .text(String(repeating: "from-scratch swift http server. ", count: 256))
            }
            // Echo the request body straight back.
            Route.post("/echo") { _, body, _ in
                ServerResponse(HTTPResponse(status: .ok), body: await body.collect())
            }
            // Surfaces the HTTPMetrics seam the MetricsMiddleware feeds (rate + errors).
            Route.get("/metrics") { _, _, _ in .text(metrics.snapshot()) }
            // Proactive content negotiation (RFC 9110 §12.5): JSON or HTML per `Accept`, greeting
            // localized per `Accept-Language`, `Vary` set, 406 when neither type fits. See
            // ``ContentNegotiation``.
            ContentNegotiation.route()
            // The execution-topology workload set (audit CR-F7 / ADR 0007), behind
            // HTTPD_EXEC_ROUTES=1 so the five-route parity set the comparative harness measures
            // stays byte-identical when the flag is unset. Empty otherwise.
            ExecutionTopology.routes()
            // A trailing `*path` catch-all capturing the remaining path (RFC 3986 §3.3).
            Route.get("/files/*path") { _, _, context in
                .text("would serve: \(context.parameters["path"] ?? "")\n")
            }
            // A route group: `/api/*` share a prefix and a scoped access log (per-group middleware).
            RouteGroup(
                "/api",
                middleware: [AccessLogMiddleware { print("httpd-example[api]: \($0)") }]
            ) {
                Route.get("/ping") { _, _, _ in .text("pong\n") }
                Route.get("/echo/:message") { _, _, context in
                    .text("\(context.parameters["message"] ?? "")\n")
                }
            }
            // A route-scoped WebSocket echo (RFC 6455): an `Upgrade: websocket` to `/ws` is driven by the
            // server; a non-upgrade GET to `/ws` gets 426 (the route's fallback).
            Route.webSocket("/ws", handler: makeWebSocketEcho())
        }
    }

    /// A WebSocket echo handler (RFC 6455): every text/binary message is sent straight back.
    ///
    /// Bound to a path by ``Route/webSocket(_:handler:)``, so it needs no path predicate of its own.
    private static func makeWebSocketEcho() -> ClosureWebSocketHandler {
        ClosureWebSocketHandler { event in
            switch event {
                case .message(let opcode, let payload):
                    return opcode == .text
                        ? [.sendText(String(decoding: payload, as: Unicode.UTF8.self))]
                        : [.sendBinary(payload)]
                default:
                    return []  // Ping is auto-answered by the engine; Pong/Close need no reply
            }
        }
    }

    /// Server limits, with an optional `HTTPD_MAX_CONN` env override for benchmarking/tuning.
    ///
    /// The default `maxConnectionsPerClient` (20) is a single-IP DoS guard that a loopback load test
    /// trips; set `HTTPD_MAX_CONN` to raise both the per-client and global caps without recompiling.
    private static func makeLimits() -> HTTPLimits {
        let environment = ProcessInfo.processInfo.environment
        // One `with` transaction rather than a run of field assignments: every override lands, then
        // every range and cross-field invariant is re-established once (audit CR-F15).
        let baseLimits: HTTPLimits =
            environment["HTTPD_BALANCED"] == "1" ? .default : .maximumThroughput
        return baseLimits.with { limits in
            if let raw = environment["HTTPD_MAX_CONN"], let value = Int(raw) {
                limits.maxConnectionsPerClient = value
                limits.maxConnections = value
            }
            // WebSocket message ceiling (bytes). The Autobahn conformance job raises it to cover the
            // suite's 16 MiB section-9 messages without changing the shipped default for real loads.
            if let raw = environment["HTTPD_WS_MAX_MESSAGE"], let value = Int(raw) {
                limits.maxWebSocketMessageSize = value
            }
        }
    }

    /// The HTTP/3 listener: the portable QUIC stack by default (ADR 0019, using a fresh P-256 dev
    /// identity which its TLS engine signs natively), or Network.framework's QUIC on Apple
    /// platforms when `HTTPD_QUIC=network` is set.
    private static func makeQUICTransport(
        _ configuration: TransportConfiguration
    ) throws -> (any QUICServerTransport)? {
        #if canImport(Network)
            if ProcessInfo.processInfo.environment["HTTPD_QUIC"] == "network" {
                return QUICTransportFactory.make(configuration)
            }
        #endif
        let pem = try DevTLSIdentity.selfSignedPEM(key: .p256)
        let identity = try TLSCertificateIdentity(
            certificateChainPEM: pem.certificatePEM,
            privateKeyPEM: pem.privateKeyPEM
        )
        return PortableQUICServerTransport(
            host: configuration.host,
            port: configuration.port,
            identity: identity,
            alpnProtocols: ["h3"]
        )
    }

    // MARK: Argument parsing

    private static func parsePort() -> UInt16 {
        let arguments = CommandLine.arguments
        if arguments.count > 1, let port = UInt16(arguments[1]) {
            return port
        }
        return 8_080
    }

    private static func parseBackbone() -> TransportBackbone {
        let arguments = CommandLine.arguments
        if arguments.count > 2, let backbone = TransportBackbone(rawValue: arguments[2]),
            backbone != .fake
        {
            return backbone
        }
        // Default: the event-driven `recommended` backbone (posixKqueue on Darwin / posixEpoll on
        // Linux) — sharded one loop per core with pinned, inline-on-the-loop handlers (audit R4): a
        // bounded thread count and a tight latency tail under concurrency. (swiftSystem is now the same
        // event-driven model over swift-system's typed FileDescriptor and performs equivalently; it
        // stays selectable by name.) TLS — and therefore h2-over-TLS and h3 — is honored only by
        // Network.framework, so fall back to it whenever TLS is requested.
        #if canImport(Network)
            return arguments.contains("tls") ? .networkFramework : .recommended
        #else
            return .recommended  // Linux: resolves to posixEpoll, the I/O floor (G0).
        #endif
    }

    /// A throwaway self-signed TLS identity when `tls` appears in the arguments (dev/test only).
    ///
    /// Advertises ALPN `h2` + `http/1.1`, so a `--http2` client negotiates HTTP/2 over TLS
    /// (RFC 9113 §3.3). The Network.framework backbone takes the PKCS#12 form; the portable
    /// TLS backbone (Phase 3d, the HTTPTLS engine) takes PEM — its intake parses no PKCS#12.
    private static func makeTLS() -> TransportTLS? {
        guard CommandLine.arguments.contains("tls") else {
            return nil
        }
        do {
            guard parseBackbone() == .portableTLS else {
                return try DevTLSIdentity.selfSigned()
            }
            let pem = try DevTLSIdentity.selfSignedPEM()
            return TransportTLS(
                pem: TransportTLS.PEMIdentity(
                    certificateChainPEM: pem.certificatePEM,
                    privateKeyPEM: pem.privateKeyPEM
                )
            )
        }
        catch {
            print("httpd-example: TLS disabled — \(error)")
            return nil
        }
    }
}
