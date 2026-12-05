//
//  StaticFilesAndTLSDemo.swift
//  HTTPDemos
//
//  Demo 4 — Hardened static asset & TLS/mTLS server:
//  - Descriptor-pinned `FileResponder` (symlink-escape resistant, precompressed `.br`/`.zst`/`.gz`,
//    optional SPA fallback, zero-copy `sendfile(2)` on POSIX backbones).
//  - Full RFC 9110 §13/§14 stack: `RangeMiddleware` (206/416), `ConditionalRequestMiddleware`
//    (weak ETag + 304/412), `CompressionMiddleware`, `SecurityHeadersMiddleware`, and `DateHeaderMiddleware`.
//  - Optional TLS 1.3 + ALPN (`h2`, `http/1.1`) transport builder via `TransportConfiguration`.
//

internal import HTTPCore
public import HTTPServer
public import HTTPTransport

/// Hardened static file server demo with Range, conditional requests, precompression, and TLS.
public struct StaticFilesAndTLSDemo: Sendable {
    /// Composed static file responder ready to pass into `HTTPServer`.
    public let responder: any HTTPResponder

    /// Builds the hardened static asset server rooted at `rootDirectory`.
    public init(
        rootDirectory: String,
        spaFallback: String? = nil,
        autoindex: Bool = false,
        nowSeconds: (@Sendable () -> Int)? = nil
    ) {
        let files = FileResponder(
            root: rootDirectory,
            precompressed: true,
            autoindex: autoindex,
            fallback: spaFallback
        )
        let router = Router {
            Route.get("/healthz") { _, _, _ in .text("ok\n") }
            Route.get("/whoami") { _, _, context in
                let proto = context.connection.negotiatedApplicationProtocol ?? "http/1.1"
                let secure = context.connection.isSecure ? "true" : "false"
                let subject = context.connection.tlsPeerSubject ?? ""
                return .json(
                    Array(
                        "{\"secure\":\(secure),\"alpn\":\"\(proto)\",\"tlsPeerSubject\":\"\(subject)\"}"
                            .utf8
                    )
                )
            }
            Route.get("/") { await files.respond(to: $0, body: $1, context: $2) }
            Route.get("/*path") { await files.respond(to: $0, body: $1, context: $2) }
        }

        self.responder =
            router
            .layered(with: RangeMiddleware())
            .layered(with: ConditionalRequestMiddleware())
            .layered(with: SecurityHeadersMiddleware())
            .layered(with: ServerHeaderMiddleware("ah-demo-static/1.0"))
            .layered(
                with: nowSeconds.map(DateHeaderMiddleware.init(now:)) ?? DateHeaderMiddleware()
            )
            .layered(with: CompressionMiddleware())
    }

    /// Creates a `TransportConfiguration` for cleartext POSIX kqueue/epoll or TLS 1.3 (ALPN h2/h1).
    public static func transportConfiguration(
        host: String = "127.0.0.1",
        port: UInt16 = 0,
        tls: TransportTLS? = nil
    ) -> TransportConfiguration {
        let backbone: TransportBackbone
        if tls != nil {
            #if canImport(Darwin)
                backbone = .networkFramework
            #else
                backbone = .portableTLS
            #endif
        }
        else {
            #if canImport(Darwin)
                backbone = .posixKqueue
            #else
                backbone = .posixEpoll
            #endif
        }
        return TransportConfiguration(
            host: host,
            port: port,
            backbone: backbone,
            tls: tls,
            performanceProfile: .balanced
        )
    }
}
