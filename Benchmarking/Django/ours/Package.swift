// swift-tools-version: 6.4
// The HTTP subject for the Django comparison uses the published library with the same
// routes and load generator as Django. Benchmark-only dependencies stay in this package.

import PackageDescription

// Keep the JSON adapter opt-in; both dependencies resolve from their published main branch.
let aemiJSON = Context.environment["BENCH_AemiJSON"] != nil

var dependencies: [Package.Dependency] = [
    .package(name: "AemiHTTP", path: "../../..")
]

if aemiJSON {
    dependencies.append(.package(url: "https://github.com/g-cqd/AemiJSON.git", from: "0.2.12"))
}

var benchDependencies: [Target.Dependency] = [
    .product(name: "HTTPCore", package: "AemiHTTP"),
    .product(name: "HTTPServer", package: "AemiHTTP"),
    .product(name: "HTTPTransport", package: "AemiHTTP")
]
var benchSettings: [SwiftSetting] = []

if aemiJSON {
    benchDependencies.append(.product(name: "AemiJSONCore", package: "AemiJSON"))
    // The `.adjson` backend in main.swift compiles only under this flag, so the default build has no
    // dangling `import AemiJSONCore`.
    benchSettings.append(.define("BENCH_AemiJSON"))
}

let package = Package(
    name: "ours-bench",
    // Matches the HTTP package floor. SwiftPM refuses to resolve a dependent whose platform floor is
    // below its dependency's, so this is not decoration — it has to track Package.swift's `.macOS`.
    platforms: [.macOS("15.6")],
    dependencies: dependencies,
    targets: [
        .executableTarget(
            name: "ours-bench",
            dependencies: benchDependencies,
            swiftSettings: benchSettings
        )
    ]
)
