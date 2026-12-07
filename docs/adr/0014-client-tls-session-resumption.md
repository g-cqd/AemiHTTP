# ADR 0014 — The portable TLS client resumes sessions, psk_dhe_ke only and never 0-RTT

- **Status:** Accepted
- **Context date:** 2026-12-07

## Context

The in-house TLS 1.3 client (ADR 0011; the portable stack of ADR 0012, the only one on Linux) ignored
NewSessionTicket: every connection to a server repeated the full handshake, its certificate chain validation and
signature checks, where `URLSession` and Network.framework resume. The server side already issued and accepted
tickets (`TLSStatelessTicketVault`).

## Decision

1. **`TLSClientConfiguration.sessionCache`** (a `TLSClientSessionCache`) keeps the tickets a client receives, under
   `sessionCacheKey` (by default the server name). Without a cache nothing changes: tickets are read and dropped.
2. **Each NewSessionTicket becomes a PSK** derived from the resumption master secret (RFC 8446 §4.6.1), stored with
   its hash, lifetime (capped at seven days), `ticket_age_add` and the negotiated ALPN. A zero lifetime is not kept.
3. **A ticket is offered once** and removed (§C.4: reuse would let an observer link connections), only when the
   client still offers its hash and its ALPN protocol, and dropped when expired. The cache keeps four tickets per
   server and 256 servers, oldest first.
4. **The offer is `psk_dhe_ke` only** (§4.2.9): an (EC)DHE share always joins the PSK, so a resumed session keeps
   forward secrecy. `pre_shared_key` is the last extension, its binder computed over the truncated ClientHello and,
   after a HelloRetryRequest, over the transcript before it (§4.2.11.2). A HelloRetryRequest whose suite cannot use
   the PSK drops the offer (§4.1.2).
5. **No 0-RTT.** No `early_data` is ever sent; replayable data is not this client's to risk.
6. **A ServerHello selecting the PSK is checked** (index offered, hash matching, §4.2.11); the server is then
   authenticated by the PSK and sends no Certificate or CertificateVerify (§2.2). Otherwise the handshake is full.
7. **`HTTPClient` gives the portable stack one cache per client, keyed by origin `host[:port]`**, so connections to
   the same origin resume and different ports never share tickets. Portable QUIC does not resume yet.

## Consequences

- A resumed connection skips chain validation: it inherits the first connection's verdict, as every TLS 1.3 client
  does. A cache must therefore not be shared between clients with different trust; `HTTPClient` keeps one per client.
- `TLSNegotiatedParameters.resumed` reports resumption, and `TLSClientSessionCache.resumedHandshakes` counts it.
- Interoperability is tested against OpenSSL's `s_server`, which reports the second connection as reused, so a
  binder or key-schedule mistake shared by this package's client and server cannot pass unnoticed.
