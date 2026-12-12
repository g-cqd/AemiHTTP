# AemiHTTP

A from-scratch, **SwiftNIO-free** HTTP/1.1, HTTP/2, and HTTP/3 server & client library for Apple platforms and Linux, written in Swift 6. On Apple platforms it runs on **Network.framework**; on Linux it runs on **`epoll`**, in-house **TLS 1.3** (`HTTPTLS`), and portable **QUIC v1** (`HTTPQUIC`).

## Quick Start

```swift
import AemiHTTP

let server = HTTPServer {
    Get("/hello/:name") { request in
        .ok("Hello, \(request.pathParameter("name") ?? "world")!")
    }
}

try await server.listen(host: "127.0.0.1", port: 8080)
```

## Overview

- **Protocols:** HTTP/1.1 (RFC 9112), HTTP/2 (RFC 9113, HPACK, priorities, flood defenses), HTTP/3 / QUIC (RFC 9114, QPACK, WebSocket over H3 / RFC 9220).
- **Server & middleware:** Result-builder routing DSL, compression, caching, sessions, CORS, rate limiting, `problem+json`, timeouts, route-scoped WebSocket broadcast hub with `onOpen`/`onClose` lifecycle hooks and lazy/pooled `permessage-deflate` (`preferNoContextTakeover`), streaming request/response bodies, mutual TLS, zero-copy `sendfile(2)` static files, and hot certificate/responder reload.
- **Modular products:** `AemiHTTP` (umbrella), `HTTPCore`, `HTTPClientSeam`, `HTTPClient` (HTTP/1.1, HTTP/2 ALPN multiplexing, HTTP/3 + `Alt-Svc`), `HTTPServer` (HTTP/1.1, HTTP/2, HTTP/3), `HTTP1`, `HTTP2`, `HTTP3`, `HTTPQUIC` (RFC 9000/9001/9002 portable QUIC v1 client & server), `HTTPTLS`, `HTTPTransport`, `HTTPTestSupport`.

## Why

- **Closest to the hardware on Apple platforms, without NIO.** The transport is
  `NWListener` / `NWConnection` / `NWConnectionGroup` (TLS, ALPN and QUIC included), bridged to
  Swift Concurrency. No `EventLoop`, no NIO channel pipeline.
- **Standards-first.** Every parser and validator cites the exact RFC section it implements.
- **Failsafe.** Hostile input is bounded by design: iterative (non-recursive) parsers, strict
  limits with fail-closed behavior, and fuzz/property tests on every parser.

## Design principles

| Principle | How |
|---|---|
| **Sans-I/O engines** | Protocol engines are pure state machines (`feed(bytes) → events`); Network.framework is isolated to `HTTPTransport`. Enables millisecond unit tests, fuzzing, and reuse. |
| **No recursion** | All parsers/tries/Huffman decoders are explicit iterative loops — no stack exhaustion on adversarial input. |
| **Strict safety** | Swift 6 complete concurrency, value types, typed `throws`; no force-unwrap / force-cast / IUO (lint-enforced). |
| **Zero-copy first** | Parsing runs over borrowed buffers via a bounds-checked `ByteReader` that returns offsets/ranges — never intermediate copies. Bytes become owned values only when they must outlive the receive buffer. |
| **Multithreaded** | Work scales across cores: each connection is served by its own `Task` off a discarding task group, and the hot path holds no global locks — per-connection state is isolated and guarded by `Mutex`/`Atomic` from `Synchronization`. |
| **Minimal allocation** | Reused scratch space and ring-buffer compression tables on top of the zero-copy reader — targeting 200k rps. |
| **Own currency types** | First-party `HTTPRequest`/`HTTPResponse`/`HTTPFields`/`HTTPStatus`/`HTTPMethod` (RFC 9110), shared across h1/h2/h3 — no third-party dependencies; the byte substrate takes the first-party `Aemi` package (SIMD kernels & runtime primitives), pinned to an exact revision and CI-enforced. |

## Standards

**Implemented:** HTTP Semantics (RFC 9110), Caching (RFC 9111), HTTP/1.1 (RFC 9112) with
request-smuggling defenses, HPACK (RFC 7541) + HTTP/2 (RFC 9113) with the Rapid Reset and
CONTINUATION-flood defenses, QPACK (RFC 9204) + HTTP/3 (RFC 9114) over QUIC (Network.framework,
RFC 9000/9001/9002), WebSocket (RFC 6455) over h1 and h2/h3 (RFC 8441 / RFC 9220) with
permessage-deflate (RFC 7692), Structured Fields (RFC 8941), Cookies (RFC 6265), Priorities
(RFC 9218), Alt-Svc (RFC 7838), TLS 1.3 (RFC 8446) with ALPN (RFC 7301), mutual TLS with X.509
peer identity (RFC 5280) and PEM intake (RFC 7468), problem+json (RFC 9457), multipart forms
(RFC 7578), and JWT verification (RFC 7519).

Security hardening is traced to its RFC §/CVE in `SECURITY.md` (e.g. HTTP/2 Rapid
Reset CVE-2023-44487, CONTINUATION flood CVE-2024-27316, request smuggling, decompression bombs).

## Platform support

| Platform | HTTP/1.1 | HTTP/2 | WebSocket | HTTP/3 | TLS | Compression (out) |
|---|:--:|:--:|:--:|:--:|---|---|
| macOS 15+ / iOS 18+ | ✅ | ✅ | ✅ | ✅ | Network.framework / `HTTPTLS` | br · zstd · gzip |
| Linux (glibc · x86-64 / arm64) | ✅ | ✅ | ✅ | ✅ | `HTTPTLS` (`AemiMLKEM` + `AemiAEAD`) | zstd · gzip · br† |

The sans-I/O engines (h1/h2/h3, HPACK/QPACK, WebSocket) are pure Swift and identical on every platform;
only the I/O floor differs — Network.framework / kqueue on Apple, an `epoll` backbone on Linux. The full
test suite runs on both (CI: `ubuntu-latest` + macOS; locally, `scripts/linux-test.sh` via apple/container).
HTTP/3 uses `HTTPQUIC` — the portable QUIC v1 client and server over POSIX UDP with in-house TLS 1.3
(`HTTPTLS`) — by default on both Apple platforms and Linux ([ADR 0019](docs/adr/0019-portable-quic-default-on-apple-platforms.md));
Network.framework QUIC remains available as an opt-in backend on Apple platforms. The portable stack enforces the
RFC 9000/9001/9002 transport rules itself — every limit it advertises, closes with the mandated codes, loss
recovery with probe timeouts — and passes h3spec's QUIC and HTTP/3 server checks; see
[ADR 0015](docs/adr/0015-portable-quic-transport-rules.md). The server sends at most three times what it received
to an address it has not validated (§8.1), and discards a session idle past `idleTimeout` (default 30 s, §10.1) or
whose handshake is not done within `handshakeTimeout` (default 10 s).

An outbound **HTTP client** (`HTTPClient`) rides the same POSIX backbones (no `URLSession`, no libcurl /
OpenSSL on Linux): keep-alive pooling, deadlines, redirects, and zstd / gzip / deflate decoding — see
[ADR 0011](docs/adr/0011-outbound-http-client.md). Its TLS is Network.framework's on Apple platforms (TLS 1.2
and 1.3, SecTrust evaluation) and the in-house TLS 1.3 engine elsewhere — see
[ADR 0012](docs/adr/0012-client-tls-on-apple-platforms.md). It reaches origins directly or through HTTP CONNECT and
SOCKS5 proxies, configured explicitly, from curl's environment variables, or from the system's settings and proxy
auto-configuration — see [ADR 0013](docs/adr/0013-client-proxies.md). Its portable TLS client resumes sessions
from the tickets servers issue — see [ADR 0014](docs/adr/0014-client-tls-session-resumption.md).

zstd is the vendored libzstd (`HTTPZstd`, regenerated by `scripts/vendor-zstd.sh`; see
[ADR 0010](docs/adr/0010-vendored-zstandard.md)), compiled into every build and streamed like gzip.
† Opt-in: the Linux `Brotli` coding (system libbrotli) is an SE-0450 package trait — build with
`swift build --traits Brotli`, or depend with `.package(url: …, from: …, traits: ["Brotli"])`. `HTTP_PORTABLE_TLS` (env var) enables the vendored,
symbol-prefixed BoringSSL TLS backbone — the default Apple build uses Network.framework's TLS. On
Linux gzip is always available (system zlib). See
[ADR 0004](docs/adr/0004-portable-tls-backbone.md).

## Requirements

- Swift 6.4+. macOS 15.6+ / iOS 18+; Linux (glibc — Ubuntu 22.04+, x86-64 / arm64) for HTTP/1.1 · HTTP/2 · WebSocket.
- Strictest reuse-safe settings (Swift 6 language mode; `ExistentialAny`,
  `InternalImportsByDefault`, `MemberImportVisibility`). Warnings-as-errors and sanitizers run in CI.

## Build & test

Build artifacts are kept out of the source tree, in `/tmp`:

```sh
swift build  --scratch-path /tmp/swiftpm-build/HTTP
swift test   --scratch-path /tmp/swiftpm-build/HTTP
swift format lint --strict --recursive Sources Tests Package.swift
swiftlint lint --strict
```

## Milestones


- **M0** — Package scaffold & tooling ✅
- **M1** — `HTTPCore` (RFC 9110 semantics, byte primitives, limits, Huffman) ✅
- **M2** — HTTP/1.1 engine (RFC 9112) + smuggling defenses ✅
- **M3** — `HTTPTransport` (Network.framework + POSIX kqueue/Dispatch/swift-system + Linux epoll + portable BoringSSL TLS), TLS + ALPN, mTLS, SNI multi-cert, hot reload, dev certs ✅
- **M4** — HTTP/1.1 server, routing result-builder DSL, request seam (context/body), streaming bodies ✅
- **M5** — HPACK (7541) + HTTP/2 (9113): full sans-I/O connection/stream engine, response encoding, flow control, Rapid Reset + CONTINUATION-flood defenses, RFC 9218 priorities, ALPN wiring ✅
- **M6** — Middleware (~25: compression in/out, caching, cookies, CORS, sessions, rate limiting, timeouts, problem+json, …) + WebSocket (route-scoped, hub, permessage-deflate) ✅
- **M7** — QPACK (9204) + HTTP/3 (9114) over QUIC, WebSocket-over-h3 (9220) ✅
- **M8** — Hardening (fuzz + conformance suites, sanitizers, trap-free request path), benchmarks, example server ✅

## License

MIT — see [LICENSE](LICENSE).

## Contributing & Security

- [Architecture Decisions](docs/adr/)
- [Standards Reference](docs/standards/)
- [Contributing](CONTRIBUTING.md)
- [Security](SECURITY.md)
- [License](LICENSE)
