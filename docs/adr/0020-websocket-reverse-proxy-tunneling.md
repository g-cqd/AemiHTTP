# ADR 0020 — Byte-tunnel WebSocket reverse proxying (HTTP/1.1 Upgrade and RFC 8441 Extended CONNECT)

- **Status:** Accepted
- **Context date:** 2026-12-09
- **Related:** ADR 0011 (outbound HTTP client), ADR 0013 (client proxies)

## Context

`ReverseProxyResponder` strips hop-by-hop headers (including `Upgrade` and `Connection`) per RFC 9110 §7.6.1 before
forwarding ordinary HTTP requests, and `HTTPServer` previously routed WebSocket upgrades (HTTP/1.1 `Upgrade:
websocket` and HTTP/2 RFC 8441 Extended CONNECT `:protocol: websocket`) exclusively to routes declared via
`Route.webSocket(...)`. As a result, a reverse proxy in front of backends or dev servers that use WebSockets (for
example, live updates, call signaling, or hot-module reload) could not proxy WebSocket connections.

Two designs were considered:

1. **Application-layer bridge:** terminate WebSocket framing on `HTTPServer`, build a new WebSocket client engine in
   `HTTPClient`, and re-frame every message across the proxy. This adds CPU overhead, risks altering fragmentation or
   extension state (`permessage-deflate`, custom extensions), and duplicates framing machinery.
2. **Raw byte tunnel:** validate the opening handshake, forward an HTTP/1.1 `Upgrade: websocket` request upstream,
   validate RFC 6455 §4.2.2 `Sec-WebSocket-Accept`, translate `101 Switching Protocols` back to `101` (for HTTP/1.1) or
   `200 OK` (for HTTP/2 RFC 8441), and splice the two raw byte streams bidirectionally with backpressure.

## Decision

1. **Decoupled server hook (`WebSocketTunnelResponder` in `HTTPServer`):**
   - `HTTPServer` defines `WebSocketTunnelResponder` and `WebSocketTunnelSession` with zero dependency on `HTTPProxy`
     or `HTTPClient`.
   - `ResponderSnapshot` unwraps `PipelineIntrospectable` (`MiddlewareChain` / `LayeredResponder`) once at reload time
     to cache `tunnelResponder` and sets `hasWebSocketRoutes = true` when `supportsWebSocketTunneling` is `true`, so
     HTTP/2 listeners automatically advertise `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1` (RFC 8441 §3).
   - Declared `Route.webSocket(...)` routes always take precedence; unmatched WebSocket upgrades fall through to
     `tunnelResponder`.
2. **Protocol-agnostic raw upgrade opener (`HTTPClient.openRawUpgrade`):**
   - Dials an unpooled HTTP/1.1 connection (`alpnProtocols: ["http/1.1"]`) honoring the client's `tlsStack`,
     `trustAnchors`, `resolveOverrides`, and `connectAddressFilter`.
   - Returns `.upgraded(HTTPClientRawUpgrade)` on `101` (preserving any trailing bytes read after `\r\n\r\n`) or
     `.rejected(HTTPResponse, [UInt8])` on non-`101` responses so the client sees the upstream's exact rejection status.
3. **Reverse proxy implementation (`ReverseProxyResponder` and `StaticOrProxyResponder`):**
   - Enforces `Via` loop detection, `HostPolicy` (`.rewriteToUpstream`, `.preserveIncoming`, `.fixed`),
     `stripPathPrefix`, `resolveOverrides`, and `dialRetryDuration`.
   - On HTTP/1.1 `Upgrade: websocket`, forwards the client's `Sec-WebSocket-Key` and validates `Sec-WebSocket-Accept`
     via `WebSocketHandshake.accept(for:)` before splicing.
   - On HTTP/2 RFC 8441 Extended CONNECT (`:protocol: websocket`), synthesizes a random 16-byte base64
     `Sec-WebSocket-Key` upstream, validates `101` + `Sec-WebSocket-Accept`, translates `101` into HTTP/2 `200 OK`
     (carrying negotiated `sec-websocket-protocol` and `sec-websocket-extensions`), and splices the consumption-gated
     HTTP/2 DATA channel with the upstream connection completely off the HTTP/2 consumer loop.
   - `StaticOrProxyResponder` routes WebSocket upgrades through the same `pathRoutes`, `acceptRoutes`,
     `alwaysProxyPrefixes`, and fallback `proxy` rules as ordinary HTTP requests.

## Consequences

- Extensions (`permessage-deflate`), subprotocols (`Sec-WebSocket-Protocol`), binary/text framing, and pings/pongs pass
  through intact with zero re-framing overhead.
- Closing or erroring on either side cancels the opposite half, closes the upstream socket, releases the upstream pool
  lease exactly once, and closes the downstream connection/stream cleanly.
- HTTP/3 RFC 9220 Extended CONNECT tunneling can reuse the exact same `WebSocketTunnelResponder` protocol when wired
  into `HTTPServer+HTTP3.swift`.
EOF