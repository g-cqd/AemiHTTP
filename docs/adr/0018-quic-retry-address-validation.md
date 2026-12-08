# ADR 0018 — The portable QUIC server validates addresses with stateless Retry tokens, on request

- **Status:** Accepted
- **Context date:** 2026-12-08

## Context

A QUIC server keeps TLS and connection state from a client's first Initial on. The source address of that Initial
is unproven, so a flood of spoofed Initials holds half-open sessions until their handshake deadline, and charges the
per-host admission limits to addresses the attacker does not own. Anti-amplification (RFC 9000 §8.1) stops the
server from being used as a reflector, but not this. RFC 9000 §8.1.2 gives the server a Retry: it answers the Initial
with a token, keeps nothing, and opens a session only for an Initial that echoes the token, which proves the client
receives at its address. A Retry costs the client one round trip.

## Decision

1. **Opt-in policy.** `PortableQUICServerTransport(addressValidation:)` takes `QUICAddressValidation`: `.never`
   (the default), `.always`, or `.aboveSessions(n)`, which retries new clients only while the listener holds more
   than `n` sessions.
2. **Stateless tokens.** `QUICRetryTokenSealer` seals, with AES-256-GCM under a random key made per listener and never
   stored, the Initial's Destination Connection ID, the Retry's Source Connection ID and the issue time. The client's
   socket address is the associated data, so a token works only from the address it was issued to. Tokens expire
   after 10 seconds.
3. **Validation before admission.** The token is checked before `ConnectionAdmission`, so admission counts only
   addresses that are proven, or that the policy did not ask to prove.
4. **Bad tokens.** A token this listener issued that has expired, or that comes in an Initial not addressed to the
   Retry's connection ID, is answered with INVALID_TOKEN (§8.1.3). A token it cannot open is treated as no token.
5. **A validated session** carries `original_destination_connection_id` and `retry_source_connection_id` from the
   token (§7.3), and its address is validated, which lifts the anti-amplification limit.

## Consequences

- A spoofed Initial costs the server one Retry, smaller than the Initial, and no state.
- A token can be replayed from the same address until it expires; that opens one session per replay, each charged
  to admission as usual. The listener keeps no record of used tokens.
- Tokens do not survive a listener restart; a client caught by a restart is retried again (and a client that already
  followed one Retry ignores a second, so its handshake fails, per RFC 9000 §17.2.5.2).
- NEW_TOKEN (tokens for future connections, §8.1.3) is not issued.
- `QUICRetryTokenTests`, `QUICServerAddressValidationTests` and `PortableQUICRetryTests` cover tokens, listener
  decisions and the handshake through a Retry.
