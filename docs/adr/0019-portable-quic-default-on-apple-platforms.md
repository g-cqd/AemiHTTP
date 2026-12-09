# ADR 0019 — The portable QUIC stack is the default HTTP/3 stack on Apple platforms

- **Status:** Accepted
- **Context date:** 2026-12-08
- **Supersedes (defaults only):** ADR 0009 / ADR 0015's opt-in status on Apple platforms

## Context

`HTTPQUIC` (`PortableQUICServerTransport`, `PortableQUICClientDialer`) was built initially as the cross-platform QUIC v1
stack (ADR 0015), while Apple platforms defaulted to Network.framework's QUIC (`NetworkQUICClientDialer`,
`QUICTransportFactory` -> `ModernQUICTransport` / `LegacyQUICTransport`).

Network.framework's QUIC has structural limits we cannot work around:

1. **Conformance:** `h3spec` records 11 platform-blocked failures against Network.framework's listener because
   `NWConnection` / `NWConnectionGroup` does not let the application send RFC 9114 / RFC 9000 `CONNECTION_CLOSE` error
   codes reliably or validate control-stream frame rules before Apple's transport drops the session.
2. **Security controls:** `NetworkQUICClientDialer` resolves DNS internally and cannot enforce
   `HTTPClientConfiguration.connectAddressFilter` (SSRF defense), and `SecProtocolOptions` exposes no key-exchange
   group selection, so `postQuantumOnly` cannot be enforced on Network.framework.
3. **Throughput and CPU cost:** Network.framework's QUIC runs at a fraction of our in-house stack's speed on Apple
   silicon.

Before making the portable stack the default on Apple platforms, it had to pass a four-part gate:

- **Interoperability:** verified against three independent QUIC/HTTP/3 implementations — `quic-go` v0.66 both ways
  with Retry and `X25519MLKEM768` (`QUICGoInteropTests`), `curl --http3-only` (`ngtcp2` + `nghttp3`) with and without
  Retry, and `nginx` (`http_v3_module` + OpenSSL 4.1) with `X25519MLKEM768` (`QUICThirdPartyInteropTests`) — plus
  differential codec tests (`QUICVarintDifferentialTests`, `QPACKDifferentialTests`).
- **Fuzzing & sanitizers:** seeded fuzzing of frames, datagrams, sealed mutated frames, Retry tokens, and transport
  parameters (`QUICFuzzTests`), green under Linux and macOS AddressSanitizer, LeakSanitizer, UndefinedBehaviorSanitizer,
  and ThreadSanitizer (CI run `48281200125`).
- **Conformance:** `Conformance · h3spec · Portable QUIC · macOS` passes all 49 external cases (15/15 `HTTP/3 servers`,
  34/34 `QUIC servers`) in CI and is enforced on `main` by an active repository ruleset.
- **Performance:** measured clean (5/5 clean rounds of `Benchmarking/Bench/h3.sh`, 10 s at 64 connections, Apple M3,
  macOS 27.2.1): `portable` serves **37,309 ±10% req/s** at **91.7 ±2% µs/req** server CPU (p50 `1.601 ms`, p99
  `3.042 ms`) against Network.framework's **6,468 ±10% req/s** at **278.5 ±6% µs/req** (p50 `8.821 ms`, p99
  `19.562 ms`) — **5.77× throughput**, **3.04× lower server CPU/req**, and **6.4× lower p99**. On the client side
  (5-round medians against the same portable server), `PortableQUICClientDialer` serves **8,424 req/s** sequential and
  **20,531 req/s** at `c=16` against `NetworkQUICClientDialer`'s **4,853** and **12,505 req/s** (**1.64–1.74×
  faster**).

## Decision

1. **`HTTPClient` defaults to `PortableQUICClientDialer` on all platforms.** When `.http3` is enabled and
   `HTTPClientConfiguration.quicDialer` is `nil`, `HTTPConnectionPool` constructs `PortableQUICClientDialer` with the
   client's `trustAnchors`, `connectAddressFilter`, and `postQuantumOnly`. Callers who explicitly want Apple's QUIC
   stack may inject `NetworkQUICClientDialer` via `configuration.quicDialer`.
2. **`httpd-example` defaults to `PortableQUICServerTransport` when `tls` is enabled** on all platforms (macOS and
   Linux alike). Setting `HTTPD_QUIC=network` opts back into `QUICTransportFactory` on Apple platforms (used by
   `Benchmarking/Bench/h3.sh`'s `ours` subject and CI's `h3spec-observation` job).
3. **Module boundary preserved.** `HTTPQUIC` depends on `HTTPTransport` (implementing `QUICServerTransport` and
   `QUICClientDialer`), so `HTTPTransport.QUICTransportFactory` remains the Network.framework factory rather than
   creating a circular dependency. Library server callers choose `PortableQUICServerTransport` directly from `HTTPQUIC`
   or `QUICTransportFactory` from `HTTPTransport`.

## Consequences

- `HTTPClient` over HTTP/3 on Apple platforms gains SSRF `connectAddressFilter` enforcement, `postQuantumOnly`
  support, `X25519MLKEM768` hybrid key exchange, and 1.64–1.74× higher throughput with zero caller configuration.
- `httpd-example` with `tls` passes all 49 `h3spec` cases out of the box and serves ~5.8× more HTTP/3 requests per
  second on Apple silicon.
- Apple's `NetworkQUICClientDialer`, `ModernQUICTransport`, and `LegacyQUICTransport` remain compiled, tested, and
  selectable whenever a caller needs OS-managed QUIC (for example, system proxy / VPN / Wi-Fi Assist integration).
- Features still pending on the portable QUIC stack (`NEW_TOKEN`, `NEW_CONNECTION_ID`, connection migration, 0-RTT)
  remain tracked in `SECURITY.md` and ADR 0015.
EOF