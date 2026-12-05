# AemiHTTP Production Demos

Four tested, production-grade server implementations in `HTTPDemos` + runnable `ah-demo` CLI and declarative `ah stack` configs.

| Demo | Command | Capabilities demonstrated |
|---|---|---|
| **1. Hardened JSON API** | `swift run ah-demo api` | JWT Bearer auth (`HTTPAuth`), per-owner tenant isolation, RFC 9457 `problem+json`, bounded store & body limits, token-bucket rate limiting, `/healthz` & `/readyz`, Prometheus `/metrics`, compression, security headers |
| **2. Real-time WS + SSE Hub** | `swift run ah-demo realtime` | Sharded `WebSocketHub` (`/ws`, origin allowlist per RFC 6455 §10.2), bounded `SSEBroadcastChannel` (`/events`, `Last-Event-ID` replay), dual fan-out via `POST /publish` |
| **3. Edge Gateway & Stack** | `swift run ah-demo edge --root ./public --upstream http://127.0.0.1:9001` or `ah stack Examples/stacks/edge-gateway.json` | Static-first `StaticOrProxyResponder`, Power-of-Two-Choices load balancing, circuit-breaker failover, active health probes, RFC 7239 `Forwarded` headers, supervised replicas (`supervised-fullstack.json`) |
| **4. Static Files & TLS/mTLS** | `swift run ah-demo files --root ./public --dev-tls` | Descriptor-pinned `FileResponder` (symlink-escape resistant, precompressed `.br`/`.zst`/`.gz`), byte ranges (`206`/`416`), weak ETag (`304`), TLS 1.3 + ALPN (`h2`, `http/1.1`), `/whoami` peer/ALPN inspection |

All four demos are library-backed in `Sources/Examples/HTTPDemos` and covered by unit, security-boundary, and real-network integration tests in `Tests/Examples/HTTPDemosTests`.
