# ADR 0012 — The client's TLS on Apple platforms is Network.framework's

- **Status:** Accepted
- **Context date:** 2026-12-07
- **Amends:** [ADR 0011](0011-outbound-http-client.md), decision 1, on Apple platforms

## Context

ADR 0011 gave `HTTPClient` the in-house TLS 1.3 client on every platform, trusting the platform PEM bundle. A
comparison against `URLSession` on macOS (2026-12-07: a local certificate lab, 19 production hosts) found what that
costs a client on Apple platforms:

- No TLS 1.2: a server that stops at TLS 1.2 fails with `protocol_version`.
- Trust is `/etc/ssl/cert.pem` only (123 roots, against 151 in the system roots keychain): no Keychain or MDM roots,
  so TLS inspection proxies fail, and none of SecTrust's certificate transparency, revocation, missing-intermediate
  fetching or distrust decisions.
- ADR 0004 had called a hand-written TLS 1.3 state machine a standing security liability; the client is the side
  that carries credentials to third parties.

## Decision

1. **`HTTPClientConfiguration.tlsStack`** chooses the TLS under HTTP/1.1 and HTTP/2: `.platform` (the default where
   Network.framework exists) or `.portable` (the in-house client, the only stack elsewhere).
2. **`.platform` dials through `NetworkFrameworkClientConnector`**: an `NWConnection` whose TLS options set SNI,
   ALPN, a TLS 1.2 floor (`minimumTLSVersion`, default `.tls12`) and a TLS 1.3 ceiling. With no `trustAnchors`,
   SecTrust's default evaluation decides. With `trustAnchors`, a verify block evaluates the chain with
   `SecPolicyCreateSSL` for the host, anchored on those roots only.
3. **`connectAddressFilter` holds on both stacks.** With a filter, the host is resolved and filtered first, and each
   permitted address is dialed as an IP endpoint (the RFC 8305 race of `ConnectionRace`), SNI and host verification
   still naming the host: an address the filter refuses is never contacted.
4. **No implicit proxy.** `preferNoProxies` is set: a proxy is the client's configuration, not the system's
   unannounced choice.
5. **A refused certificate is `HTTPClientError.tlsFailed`** on both stacks (`TransportError.tlsHandshakeFailed`
   from the transport), never a timeout or a connect failure.
6. **HTTP/3 follows the same rules.** `NetworkQUICClientDialer` completes the QUIC handshake before it returns,
   pins `trustAnchors` through its certificate validator, and reports a refused certificate as `tlsFailed`. An
   `Alt-Svc` alternative is used only on the origin's own host, so the server dialed and the name verified are
   always the origin's (RFC 7838 §2.1). Network.framework's QUIC resolves for itself and cannot pin an address,
   so with a `connectAddressFilter` the client does not use HTTP/3 through it, and an HTTP/3-only client fails
   closed; only the portable QUIC dialer the client builds itself enforces the filter.

## Consequences

- TLS 1.2 servers are reachable on Apple platforms; the portable stack still speaks TLS 1.3 only.
- Apple's server policy applies: a server certificate needs `serverAuth` extended key usage, among Apple's other
  requirements for TLS server certificates. `DevTLSIdentity`'s certificates carry it.
- Session resumption, revocation and certificate transparency come from the OS on Apple platforms.
- HTTP/3 already dialed through Network.framework (`NetworkQUICClientDialer`); it now honours the same trust,
  identity and address rules as HTTP/1.1 and HTTP/2, at the cost of HTTP/3 on Apple platforms whenever an
  address filter is set.
- The in-house TLS client stays the stack on Linux and an explicit choice on Apple platforms; its tests keep
  running there.
