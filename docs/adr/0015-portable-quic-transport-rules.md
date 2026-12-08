# ADR 0015 — The portable QUIC stack enforces RFC 9000/9001/9002 itself and stays opt-in on Apple platforms

- **Status:** Accepted
- **Context date:** 2026-12-08

## Context

`HTTPQUIC` holds a QUIC v1 client and server over POSIX UDP and the in-house TLS 1.3 (ADR 0004). The client is
`HTTPClient`'s HTTP/3 transport on Linux; the server, `PortableQUICServerTransport`, is opt-in everywhere. On Apple
platforms HTTP/3 serving defaults to Network.framework, whose HTTP/3 throughput on this repository's benchmarks was
2–3k requests per second and whose connection close cannot carry the error codes RFC 9000 mandates.

Measured on 2026-12-08, the portable server failed 27 of h3spec's 34 "QUIC servers" checks: it enforced none of the
limits it advertised, never resent lost packets except when a later ACK revealed them, and closed every error with an
HTTP/3 code. Making it a credible alternative meant implementing the transport rules, not adding features.

## Decision

1. **Both endpoints apply a packet through one shared path** (`PortableQUICSendState`, `PortableQUICConnectionCore`):
   frame checks, stream and flow-control credit (`QUICStreamLedger`), loss recovery and connection close are written
   once for client and server.
2. **Every limit the endpoint advertises is enforced** with the error RFC 9000 §20.1 assigns: stream count and flow
   control (§4), frames by packet type (§12.4), frame encodings (§19), transport parameters and the connection IDs
   they authenticate (§7.3, §7.4, §18.2), reserved bits (§17.2), and RFC 9001 §8.2's extension rule.
3. **A violation closes in every space the peer can read** (§10.2.3), with the mandated code; a TLS failure is
   CRYPTO_ERROR `0x100 + alert` (RFC 9001 §4.8); the peer's own close is answered with silence (§10.2.2).
4. **Packets that fail authentication are discarded**, never answered (RFC 9001 §5.5). Before an address is
   validated the server sends at most three times what it received (§8.1).
5. **Loss recovery follows RFC 9002 Appendix A**: packet- and time-threshold loss, a probe timeout in every space
   with data in flight (handshake flights and HANDSHAKE_DONE included), the client's anti-deadlock probe, ACK frames
   validated before use (§13.1, §19.3.1) and processed in one linear pass, and the peer's `max_ack_delay`.
6. **ACKs for 1-RTT packets are delayed** up to 25 ms unless two ack-eliciting packets arrived, one arrived out of
   order, or a packet is missing (§13.2.1, §13.2.2), so they ride on the response.
7. **Reassembly is bounded without silent loss**: CRYPTO data at most 128 KiB ahead (§7.5), stream data by its window,
   both in a bounded number of gaps; exceeding a bound closes the connection.
8. **The default on Apple platforms does not change.** The portable server remains opt-in until sending is
   congestion-window gated and it has passed interoperability testing against other QUIC implementations.

## Consequences

- h3spec v0.1.13 passes 34/34 "QUIC servers" and 15/15 "HTTP/3 servers" against the portable server, against 30/34 and
  4/15 for Network.framework; each rule has an in-repo test (`docs/standards/CONFORMANCE.md`).
- A peer that breaks a rule loses its connection instead of being accommodated; that is the RFC's intent.
- The server issues no NEW_CONNECTION_ID or migration support; `SECURITY.md` lists these as pending. Retry is
  opt-in since ADR 0018.

## Update — 2026-12-08

Sending is now gated by the NewReno congestion window and the peer's flow-control credit (`QUICSendQueue`), which
leaves interoperability testing as the remaining condition of decision 8.
