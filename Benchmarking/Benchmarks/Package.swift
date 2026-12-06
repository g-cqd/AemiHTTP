// swift-tools-version: 6.4
//
//  Package.swift — HTTPBenchmarks
//
//  An *isolated* benchmark package (Ordo `package-benchmark`), deliberately kept OUT of the root
//  manifest so benchmark tooling stays out of the HTTP library's dependency graph. SwiftPM has no
//  "dev-only" dependency concept, so a benchmark dependency in the root manifest would land in every
//  consumer's `Package.resolved`; nesting it here avoids that entirely.
//
//  Run from the repository root:
//      swift package --package-path Benchmarks benchmark
//      swift package --package-path Benchmarks benchmark list
//      swift package --package-path Benchmarks benchmark --filter 'http1/*'
//  Live-socket transport benchmarks bind loopback ports, so they need the sandbox disabled:
//      swift package --package-path Benchmarks --disable-sandbox benchmark --filter 'transport/*'
//

import PackageDescription

let package = Package(
    name: "HTTPBenchmarks",
    platforms: [.macOS("15.6")],
    dependencies: [
        .package(name: "AemiHTTP", path: "../.."),
        .package(url: "https://github.com/ordo-one/benchmark", from: "1.33.0")
    ],
    targets: [
        .executableTarget(
            name: "HTTPBenchmarks",
            dependencies: [
                .product(name: "HTTPCore", package: "AemiHTTP"),
                .product(name: "HTTP1", package: "AemiHTTP"),
                .product(name: "HPACK", package: "AemiHTTP"),
                .product(name: "HTTP2", package: "AemiHTTP"),
                .product(name: "QPACK", package: "AemiHTTP"),
                .product(name: "HTTP3", package: "AemiHTTP"),
                .product(name: "WebSocket", package: "AemiHTTP"),
                .product(name: "HTTPTransport", package: "AemiHTTP"),
                // Routing lives in HTTPServer; the F19 decision gate measures Router.resolve.
                .product(name: "HTTPServer", package: "AemiHTTP"),
                .product(name: "Benchmark", package: "benchmark")
            ],
            path: "Benchmarks/HTTPBenchmarks",
            // Benchmarks drive `Network`/`NWConnection` clients; Swift 5 mode keeps the harness free of
            // strict-concurrency friction. The library APIs it measures remain Swift 6.
            swiftSettings: [.swiftLanguageMode(.v5)],
            plugins: [
                .plugin(name: "BenchmarkPlugin", package: "benchmark")
            ]
        )
    ]
)
