// The client benchmark's contract (Benchmarking/Clients/README.md), shared by the Swift clients:
//
//   client <warm|concurrent|download|cold> <url> <h1|h2|h3> <ca.pem|-> <n> <c>
//
// one JSON line out: samples_us, elapsed_us, cpu_us (measured part only), requests, bytes, errors.
// A client that cannot speak the protocol asked for exits 3, which the runner reports as N/A.
import Foundation
import Synchronization

/// One client stack, as a scenario drives it.
public protocol BenchFetcher: Sendable {
    /// A client for `proto`, trusting only `caPath` for TLS (or the system when `-`).
    init(proto: String, caPath: String) throws
    /// GETs `url` and returns the body's length; throws for a failure or a non-2xx status.
    func fetch(_ url: URL) async throws -> Int64
    /// Releases the client's connections.
    func shutdown() async
}

/// Thrown by a fetcher that cannot speak the protocol asked for.
public struct UnsupportedProtocol: Error {
    /// The error.
    public init() {}
}

private struct Result: Encodable {
    enum CodingKeys: String, CodingKey {
        case samplesUs = "samples_us"
        case elapsedUs = "elapsed_us"
        case cpuUs = "cpu_us"
        case requests, bytes, errors
    }

    var samplesUs: [Int64] = []
    var elapsedUs: Int64 = 0
    var cpuUs: Int64 = 0
    var requests: Int64 = 0
    var bytes: Int64 = 0
    var errors: Int64 = 0
}

private func cpuMicros() -> Int64 {
    var usage = rusage()
    getrusage(RUSAGE_SELF, &usage)
    return Int64(usage.ru_utime.tv_sec + usage.ru_stime.tv_sec) * 1_000_000
        + Int64(usage.ru_utime.tv_usec + usage.ru_stime.tv_usec)
}

private func micros(since start: ContinuousClock.Instant) -> Int64 {
    let (seconds, attoseconds) = (ContinuousClock.now - start).components
    return seconds * 1_000_000 + attoseconds / 1_000_000_000_000
}

/// Parses the command line, runs the scenario with `Fetcher`, prints the result, exits.
public func runBench<Fetcher: BenchFetcher>(_ fetcher: Fetcher.Type) async {
    let args = CommandLine.arguments
    guard args.count == 7, let url = URL(string: args[2]), let n = Int(args[5]),
        let c = Int(args[6])
    else {
        FileHandle.standardError.write(
            Data("usage: client <scenario> <url> <proto> <ca.pem> <n> <c>\n".utf8))
        exit(2)
    }
    let (scenario, proto, ca) = (args[1], args[3], args[4])
    var result = Result()
    do {
        switch scenario {
            case "warm", "download":
                let client = try Fetcher(proto: proto, caPath: ca)
                for _ in 0 ..< (scenario == "download" ? 1 : 100) {
                    _ = try? await client.fetch(url)
                }
                let cpu = cpuMicros()
                let start = ContinuousClock.now
                for _ in 0 ..< n {
                    let began = ContinuousClock.now
                    do { result.bytes += try await client.fetch(url) }
                    catch { result.errors += 1 }
                    result.samplesUs.append(micros(since: began))
                }
                result.elapsedUs = micros(since: start)
                result.cpuUs = cpuMicros() - cpu
                result.requests = Int64(n)
                await client.shutdown()
            case "concurrent":
                let client = try Fetcher(proto: proto, caPath: ca)
                await withTaskGroup(of: Void.self) { group in
                    for _ in 0 ..< c {
                        group.addTask {
                            for _ in 0 ..< 4 { _ = try? await client.fetch(url) }
                        }
                    }
                }
                let next = Atomic<Int>(0)
                let cpu = cpuMicros()
                let start = ContinuousClock.now
                let (bytes, errors) = await withTaskGroup(of: (Int64, Int64).self) { group in
                    for _ in 0 ..< c {
                        group.addTask {
                            var bytes: Int64 = 0
                            var errors: Int64 = 0
                            while next.wrappingAdd(1, ordering: .relaxed).newValue <= n {
                                do { bytes += try await client.fetch(url) }
                                catch { errors += 1 }
                            }
                            return (bytes, errors)
                        }
                    }
                    var total: (Int64, Int64) = (0, 0)
                    for await part in group {
                        total.0 += part.0
                        total.1 += part.1
                    }
                    return total
                }
                result.elapsedUs = micros(since: start)
                result.cpuUs = cpuMicros() - cpu
                result.requests = Int64(n)
                result.bytes = bytes
                result.errors = errors
                await client.shutdown()
            case "cold":
                for _ in 0 ..< 3 {
                    let client = try Fetcher(proto: proto, caPath: ca)
                    _ = try? await client.fetch(url)
                    await client.shutdown()
                }
                let cpu = cpuMicros()
                let start = ContinuousClock.now
                for _ in 0 ..< n {
                    let began = ContinuousClock.now
                    let client = try Fetcher(proto: proto, caPath: ca)
                    do { result.bytes += try await client.fetch(url) }
                    catch { result.errors += 1 }
                    await client.shutdown()
                    result.samplesUs.append(micros(since: began))
                }
                result.elapsedUs = micros(since: start)
                result.cpuUs = cpuMicros() - cpu
                result.requests = Int64(n)
            default:
                FileHandle.standardError.write(Data("unknown scenario \(scenario)\n".utf8))
                exit(2)
        }
    }
    catch is UnsupportedProtocol {
        exit(3)
    }
    catch {
        FileHandle.standardError.write(Data("\(error)\n".utf8))
        exit(1)
    }
    guard let json = try? JSONEncoder().encode(result) else {
        FileHandle.standardError.write(Data("the result did not encode\n".utf8))
        exit(1)
    }
    FileHandle.standardOutput.write(json + Data("\n".utf8))
    exit(0)
}

/// The certificates in a PEM file, DER-decoded.
public func pemCertificates(_ path: String) throws -> [Data] {
    let pem = try String(contentsOfFile: path, encoding: .utf8)
    return pem.components(separatedBy: "-----BEGIN CERTIFICATE-----").dropFirst()
        .compactMap { block in
            let base64 = block.components(separatedBy: "-----END CERTIFICATE-----")[0]
                .components(separatedBy: .whitespacesAndNewlines).joined()
            return Data(base64Encoded: base64)
        }
}
