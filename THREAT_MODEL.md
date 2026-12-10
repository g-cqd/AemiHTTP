# Threat Model — `AemiHTTP`

This document defines untrusted inputs, limits, trust boundaries, formal verification controls, and the explicit Trusted Computing Base for `AemiHTTP` (`HTTPCore`, `HTTPTLS`, `HTTPQUIC`, `HTTP1`, `HTTP2`, `HTTP3`, `HPACK`, `QPACK`, `WebSocket`, `HTTPServer`, `HTTPClient`, `HTTPAuth`, `HTTPProxy`).

## Inputs

| Input | Trust | Limit | Tests |
| --- | --- | --- | --- |
| HTTP/1.1 request/response wire bytes (`HTTP1`) | Untrusted network bytes | `HTTPLimits` header/line/body caps; strict RFC 9112 smuggling & `Transfer-Encoding`/`Content-Length` rejection | `RequestParserTests` |
| HTTP/2 frames & HPACK header blocks (`HTTP2`, `HPACK`) | Untrusted network bytes | `HTTPLimits` max frame/header/field caps + `RollingRateBudget` Rapid Reset / MadeYouReset & control-frame flood caps | `HTTP2ConnectionTests`, `HPACKTests` |
| HTTP/3 frames & QPACK instructions (`HTTP3`, `QPACK`) | Untrusted network bytes | `HTTPLimits` buffered-body & blocked-stream caps + `RollingRateBudget` reset/control-frame flood caps | `HTTP3ConnectionTests`, `QPACKTests` |
| QUIC v1 packets, frames & packet numbers (`HTTPQUIC`) | Untrusted UDP datagrams | RFC 9000 §12.3 `pn ≤ 2⁶² - 1`, RFC 9001 §6.6 AEAD confidentiality/integrity limits, `RollingRateBudget` control-frame flood cap, 3× anti-amplification | `QUICAeadLimitTests`, `QUICRecoveryAndSecurityTests`, `QUICRFC9001VectorTests` |
| TLS 1.3 handshake records, extensions & tickets (`HTTPTLS`) | Untrusted network bytes | Generated RFC 8446 §A.1/§A.2 FSM + `~Copyable` cryptographic witnesses, RFC 8446 §5.5 record limits, stateless AES-256-GCM tickets | `TLSFormalInvariantTests`, `TicketVaultTests`, `PostQuantumKeyExchangeTests` |
| WebSocket frames & permessage-deflate payloads (`WebSocket`) | Untrusted network bytes | RFC 6455 masking & frame caps; CWE-409 decompression-bomb hard cap during inflate | `WebSocketTests` |
| HTTP Auth credentials, JWTs & RFC 9421 signatures (`HTTPAuth`) | Untrusted headers | Double-HMAC constant-time Basic auth, bound JWS alg (no `alg:none`/confusion), finite `now`/`leeway`, `AemiKernels.constantTimeEqual` | `JWTTests` |
| Cross-site browser requests & redirects (`HTTPServer`, `HTTPClient`) | Untrusted browser/origin headers | `CSRFMiddleware` (`Sec-Fetch-Site` + scheme-checked `Origin`), `HTTPClient` cross-origin `Authorization`/`Cookie`/`Proxy-Authorization` stripping | `Phase4bMiddlewareTests`, `TrackBStrongTypingTests` |

## Trust boundaries

1. **Untrusted network bytes → Parsers (`HTTP1`, `HTTP2`, `HTTP3`, `HPACK`, `QPACK`, `HTTPQUIC`, `HTTPTLS`, `WebSocket`):**
   - Every parser enforces bounded memory/field/expansion caps before allocating, rejects ambiguous framing (`CL` + `TE`, duplicate `Host`, malformed varints), and bounds CPU amplification via `AemiRuntime.RollingRateBudget`.
2. **TLS 1.3 & QUIC v1 cryptographic boundary (`HTTPTLS`, `HTTPQUIC`, `AemiMLKEM`, `AemiAEAD`):**
   - Handshake states (`TLSServerConnection.state`, `TLSClientConnection.state`) are `public private(set)` and transition exclusively along edges generated from `docs/formal/specs/protocol_models.json` (`FormalAutomatonState`).
   - Reaching `.connected` or leaving `CertificateVerify` requires consuming a single-use `~Copyable` witness (`VerifiedPeerCertificateVerify`, `VerifiedFinishedMAC`) whose `private init()` runs only after signature or constant-time MAC verification.
   - All symmetric AEAD records, QUIC packets, and stateless TLS session tickets execute on in-house constant-time `AemiAEAD` kernels (`PSTATE.DIT`, zero AES lookup tables, wipe-on-error) with CoW-immune `AemiKernels.SecretBuffer` / `SecretBox` key/IV storage and `XORNonceSequencer`.
3. **Proof-to-code synchronization & TCB (`docs/formal/verify.py`, CI `formal-proofs`):**
   - Single-source codegen (`scripts/generate-formal-models.py --check`) keeps Swift automata/limits and all 5 `.smt2` specs byte-for-byte synced.
   - Z3 verifies `sat` non-vacuity witness + `UNSAT` safety theorem + 5 negative mutants; `fcheck 0.7.9 proofs --strict` enforces bidirectional SMT-LIB2 statement & Swift AST body-hash locking (`.fcheck-proofs.json`).
   - Assumed in the TCB: Z3, Swift compiler/runtime, `swift-crypto`/`swift-certificates` for X25519/P-256/RSA/SHA-2/X.509 validation, libzstd (`CHTTPZstd`), and OS CSPRNG.
