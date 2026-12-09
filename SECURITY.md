# Security posture

This document traces each hardening measure to the RFC section or CVE it addresses, and is explicit
about what is **implemented** today versus **pending**. The threat model assumes all bytes from the
network are hostile until validated (input crosses the trust boundary at `TransportConnection`).

The sans-I/O engines fail **closed**: a malformed or hostile message produces a typed error mapped
to the correct protocol response (4xx / RST_STREAM / GOAWAY), never a silent truncation, fail-open,
or trap.

## Implemented

### Memory & control-flow safety
| Defense | Mechanism | Reference |
|---|---|---|
| No out-of-bounds reads on adversarial input | `ByteReader` is `~Escapable` over a `RawSpan`; every accessor is bounds-checked | `Sources/Core/HTTPCore/ByteReader.swift` |
| No stack exhaustion | All parsers/decoders are iterative — no recursion | `Huffman.swift`, `HPACK*`, `HTTP1/*` |
| No force-unwrap / force-cast / `try!` / `as Any` | Lint-enforced (SwiftLint `force_*`, `implicitly_unwrapped_optional`) | `.swiftlint.yml` |
| Data-race safety | Swift 6 language mode, `Sendable` value types, `Mutex`/`Atomic`; ASan, TSan and UBSan run as **required** CI gates on macOS and Linux | `Package.swift`, `.github/workflows/ci.yml` (`sanitizers-required`, `sanitizers-linux`) |
| No use of a released descriptor number (CWE-672 / CWE-362) | Every syscall and readiness registration on a raw descriptor runs inside `DescriptorGate.withOpen`; close seals the gate before the number is released, so a later socket that reuses it is never read or written. Covers the kqueue, epoll and swift-system connections, portable TLS, the TCP connector, and the portable QUIC client and server UDP sockets | `Sources/Core/HTTPCore/DescriptorGate.swift`; `DescriptorReuseTests`, `PortableQUICClientCreditTests.closedConnectionNeverSendsOnItsNumber` |
| Server keys never written to the keychain (CWE-312) | PKCS#12 identities import with `kSecImportToMemoryOnly`; previously `SecPKCS12Import` persisted each server private key in the login keychain | `NetworkFrameworkTLS.identity(pkcs12:passphrase:)`; `NetworkFrameworkTLSTests.importPersistsNoPrivateKey` |
| Unsafe-construct containment | SE-0458 strict memory safety enforced as a build error on the zero-count targets; the rest held by a counted budget that may fall but never rise, with suppressions (`@unchecked Sendable` etc.) ratcheted separately at exact equality | ADR 0009, `Package.swift` (`strictMemorySafeTargets`), `scripts/strict-memory-safety.py` |

### Request smuggling (RFC 9112)
| Defense | Reference | Location |
|---|---|---|
| `Content-Length` + `Transfer-Encoding` together rejected | RFC 9112 §6.1 | `HTTP1/RequestParser.swift:96` |
| Only final `chunked` accepted; compound codings rejected | RFC 9112 §6.1/§7.1 | `RequestParser.swift` (`isChunked`) |
| Conflicting / malformed `Content-Length` (incl. comma lists) → invalid | RFC 9112 §6.3 | `HTTPCore/HTTPFields+ContentLength.swift` |
| Obsolete line folding (obs-fold) rejected | RFC 9112 §5.2 | `HTTP1/HeaderParser.swift:39` |
| Request-target control/DEL/whitespace rejected before materialization | RFC 9110 §4 | `HTTP1/RequestLineParser.swift:52` |
| Strict `CRLF`; bare CR is a framing error | RFC 9112 §2.2 | `RequestLineParser.swift`, `HeaderParser.swift` |
| Exactly one `Host` for HTTP/1.1 | RFC 9110 §7.2 | `RequestParser.swift:75` |

### Header injection / response splitting
| Defense | Reference | Location |
|---|---|---|
| Field values reject CR, LF, NUL (and other C0 controls, DEL) | RFC 9110 §5.5, CWE-113 | `HTTPCore/FieldValidation.swift:89` |
| Field names must be a `token` | RFC 9110 §5.6.2 | `FieldValidation.swift:41` |

### Integer overflow
| Defense | Reference | Location |
|---|---|---|
| Chunk-size hex accumulation overflow-checked | RFC 9112 §7.1 | `ChunkedDecoder.swift:70` |
| Body size bounded without trapping addition | RFC 9110 §15.5 | `ChunkedDecoder.swift:42` |
| HPACK prefix-integer magnitude + continuation-octet (padding) bound | RFC 7541 §5.1 | `HPACK/HPACKInteger.swift:64` |
| Flow-control window increment ≤ 2³¹−1 | RFC 9113 §6.9.1 | `HTTP2/HTTP2FlowControlWindow.swift:59` |

### Resource exhaustion (defense-in-depth limits — `HTTPLimits`)
| Limit | Attack | Response |
|---|---|---|
| `maxRequestLineLength` | buffer abuse | 414 |
| `maxFieldSize`, `maxHeaderListSize`, `maxFieldCount` | header abuse / cookie-splitting | 431 |
| `maxBodySize` | oversized body | 413 |
| HPACK cumulative decoded-list size; string-length; dynamic-table cap (§4.2/§6.3) | HPACK decompression bomb | COMPRESSION_ERROR |
| `headerReadTimeout` (cumulative), `idleTimeout`, `keepAliveTimeout` | Slowloris / slow-read | 408 / close |

Every limit is `let`, and every value passes one clamp on the way in (audit CR-F15,
`HTTPLimitsBounds.swift`): the ranges the type documents — RFC 9113 §4.2's 2¹⁴ … 2²⁴−1 frame size,
§6.9.1's 2³¹−1 window, a strictly positive timeout, a `0...1` accept-resume ratio — are enforced
rather than described, and the three cross-field invariants (`maxConnectionsPerClient ≤
maxConnections`, `streamReceiveWindow ≤ connectionReceiveWindow`, `maxDecompressedBodySize ≥
maxBodySize`) are re-established on every construction. `HTTPLimits.init(validating:)` refuses instead
of repairing, for configuration that arrives from outside the program. Current defaults: 16 MiB body,
4 MiB WebSocket message, 64 MiB decompressed, 16 384 / 64 connections.

Lower defaults narrow the window on a memory-exhaustion bug; they do not close it and are not a
substitute for backpressure. What bounds what one connection can make the server hold is the bounded
transport→application handoff (`maxQueuedInboundBytes`/`maxQueuedInboundChunks`) and the
consumption-gated receive windows.

### HTTP/2 (RFC 9113) — sans-I/O engine (request path)
Frame-size cap → FRAME_SIZE_ERROR (`HTTP2FrameDecoder.swift`); SETTINGS per-parameter validation
(`HTTP2Settings.swift`); HEADERS padding validation (`HTTP2HeadersFrame.swift`); pseudo-header
ordering/dedup, lowercase field-name enforcement (§8.2.1), forbidden connection-specific fields
(§8.2.2), `TE: trailers` only (`HTTP2RequestMapper.swift`); §5.1 stream state machine
(`HTTP2Stream.swift`); and the **CONTINUATION flood guard (CVE-2024-27316)** — caps on
CONTINUATION-frame count and cumulative block size → ENHANCE_YOUR_CALM
(`HTTP2HeaderBlockAccumulator.swift`). Request body bounded per stream **and per connection** by
`maxBodySize` — the cross-stream sum of un-dispatched body is capped, so concurrent partial uploads
cannot exhaust memory (`HTTP2Connection+FlowControl.swift`; see the deep-hardening note below).
Rapid-Reset *counter*, `maxConcurrentStreams` enforcement (→ REFUSED_STREAM), and inbound flow control
are implemented, now with a time-windowed rolling budget (see the audit-hardening note below).

### QUIC (RFC 9000/9001/9002) — portable client and server (`HTTPQUIC`, `PortableQUICClientConnection`)
CVE references name the published vulnerability class each row defends against (NVD).

| Defense | Reference | Location / test |
|---|---|---|
| Packets that fail authentication or carry a malformed protected header are discarded, never answered or fatal | RFC 9001 §5.5 | `QUICPacketCodec.decodeDatagram`; `QUICReceiveHardeningTests` |
| A server session opens only for a QUIC v1 Initial ≥ 1,200 bytes with valid CID lengths; none is kept for a first datagram that authenticates nothing | RFC 9000 §7.2, §14.1, §17.2; CVE-2026-44436, CVE-2026-14456 class | `PortableQUICServerTransport.acceptableNewInitial`; `QUICReceiveHardeningTests` |
| Frames an Initial or Handshake packet may not carry → PROTOCOL_VIOLATION (their keys derive from public values) | RFC 9000 §12.4 | `QUICFrame.isPermitted(in:)`; `QUICReceiveHardeningTests`, `PortableQUICClientCreditTests` |
| Duplicate packets dropped before processing; ACKs report exactly what arrived, in bounded ranges | RFC 9000 §12.3, §13.2 | `QUICReceivedPackets`; `QUICReceivedPacketsTests` |
| ACK of an unsent packet → PROTOCOL_VIOLATION; ranges below 0 → FRAME_ENCODING_ERROR; ≤ 256 ranges read; one linear walk (a 5,000-range ACK against 20,000 packets: 25 s → 51 ms) | RFC 9000 §13.1, §19.3.1; CWE-407; CVE-2026-63075 class | `QUICLossRecovery.validatedAck`; `QUICAckValidationTests` |
| Peer ACK Delay scaled by its `ack_delay_exponent`, saturating | RFC 9000 §18.2, §19.3 | `QUICLossRecovery.ackDelay`; `QUICAckValidationTests` |
| Stream count and flow control enforced (STREAM_LIMIT / FLOW_CONTROL / STREAM_STATE / FINAL_SIZE), credit returned as the application reads, finished streams freed | RFC 9000 §4; CWE-770; CVE-2025-47950, CVE-2026-32934, CVE-2026-44433 class | `QUICStreamLedger`; `PortableQUICServerCreditTests`, `PortableQUICClientCreditTests` |
| Reassembly bounded without silent loss: CRYPTO ≤ 128 KiB / 32 ranges → CRYPTO_BUFFER_EXCEEDED; STREAM ≤ window / 128 ranges → INTERNAL_ERROR | RFC 9000 §7.5; CVE-2026-10740, CVE-2026-25800 class | `QUICByteReassembler`; `QUICByteReassemblerLimitTests`, `QUICReceiveHardeningTests` |
| A refused connection (admission limits) is answered with CONNECTION_REFUSED in an Initial smaller than the Initial it answers, so the client fails at once and nothing is amplified | RFC 9000 §5.2.2, §8.1 | `PortableQUICServerTransport.refusal`; `PortableQUICEndToEndTests.refusedConnectionIsToldSo` |
| Stream data leaves only within the peer's MAX_DATA / MAX_STREAM_DATA credit and the NewReno congestion window; what does not fit waits, in order, and is never dropped | RFC 9000 §4.1; RFC 9002 §7 | `QUICSendQueue`, `PortableQUICSendState.sealQueuedStreamData`; `QUICSendQueueTests`, `PortableQUICSendGatingTests` |
| Anti-amplification: ≤ 3× received bytes to an unvalidated address, every received byte counted | RFC 9000 §8.1; CVE-2026-35191 class | `QUICAmplificationLimit`; `PortableQUICServerAmplificationTests` |
| Every handshake flight and HANDSHAKE_DONE is tracked by loss recovery and resent on the probe timeout, in each space with data in flight | RFC 9002 §6.2; RFC 9001 §4.9 | `PortableQUICSendState.sealCryptoFlights`, `QUICLossRecovery.onLossDetectionTimeout`; `PortableQUICHandshakeLossTests` |
| Idle timeout (at least three probe timeouts) and handshake deadline discard abandoned sessions, on the server and the client alike; each end adopts the shorter advertised timeout | RFC 9000 §10.1 | `QUICIdleTimer`, `PortableQUICConnectionCore.startIdleTimer`; `QUICIdleTimerTests`, `PortableQUICEndToEndTests.idleSessionsExpire`, `PortableQUICClientIdleTests` |
| A client's handshake is confirmed only by HANDSHAKE_DONE; until then it arms no 1-RTT probe timeout | RFC 9001 §4.1.2; RFC 9002 §6.2.1 | `PortableQUICTransportState.handshakeConfirmed`; `PortableQUICHandshakeLossTests.lostHandshakeDone` |
| With `addressValidation` on, a new client gets a Retry and no state until it echoes the token: AES-256-GCM, per-listener key, bound to its address, expiring after 10 s; a stale or misdirected token gets INVALID_TOKEN; validation precedes admission | RFC 9000 §8.1.2, §8.1.3, §7.3 | `QUICRetryTokenSealer`, `PortableQUICServerTransport.validateAddress`; `QUICRetryTokenTests`, `QUICServerAddressValidationTests`, `PortableQUICRetryTests` |
| The portable QUIC client is the default HTTP/3 dialer on all platforms (ADR 0019), enforcing `connectAddressFilter` and `postQuantumOnly` and offering the hybrid X25519MLKEM768 key share first where ML-KEM is available (macOS 26 and later; swift-crypto elsewhere); its ClientHello spans as many Initial packets as it needs, each in a datagram of at least 1,200 bytes | RFC 9000 §14.1; draft-ietf-tls-ecdhe-mlkem; ADR 0019 | `HTTPConnectionPool.resolvedQUICDialer`, `TLSDefaults.groups`, `PortableQUICSendState.sealCryptoFlights`; `PortableQUICPostQuantumTests`, `HTTPClientHTTP3SafetyTests` |
| The PATH_CHALLENGE frames of one packet are answered in one packet | RFC 9000 §8.2.2 | `PortableQUICConnectionCore.answer`; `PortableQUICPathChallengeTests` |
| HTTP/2 client enforces trailing `HEADERS` `END_STREAM` (RFC 9113 §8.1) and a rolling server control-frame flood budget (PING, SETTINGS, PRIORITY, unknown, empty non-`END_STREAM` DATA, CONTINUATION) | RFC 9113 §8.1; CVE-2019-9512/9513/9515/9518, CVE-2024-27316 | `HTTP2ClientConnection.chargeControlFrame`, `HTTP2ClientConnection.finishHeaderBlock`, `HTTP2HeaderBlockAccumulator`; `HTTP2ClientSecurityAuditTests` |
| HTTP/3 request streams have read deadlines, so a slow or silent peer cannot hold a request open | CVE-2026-88878 class (read timeouts not applied to the HTTP/3 request path) | `HTTP3StreamDeadlines`; `HTTPServerHTTP3DeadlineTests` |
| QPACK decoded header and trailer field sections are bounded by `maxHeaderListSize` and `maxFieldCount` (not only wire length) | RFC 9204 §3.2.1; CVE-2025-64702, CVE-2026-40898 (CWE-770) | `QPACKDecoder.decode`, `HTTP3Connection.handleRequestHeaders`; `HTTP3SecurityAuditTests` |
| Oversized reserved/unknown/DATA frame lengths fail immediately with `H3_EXCESSIVE_LOAD` without pre-allocation or buffering; unknown/GREASE frames on request streams charge the control-frame cap | RFC 9114 §7.1, §7.2.8; CVE-2026-56816, CVE-2026-12523 (CWE-400) | `HTTP3FrameDecoder.nextFrameRange`, `HTTP3Connection.handleRequestFrame`; `HTTP3SecurityAuditTests` |
| `QPACKEncoder` caps unacknowledged dynamic sections across all streams (`defaultMaxOutstandingSections = 1,024`), falling back to static `RIC = 0` encoding when a peer withholds Section Acknowledgments | RFC 9204 §4.4.1; CVE-2026-100660 (CWE-770) | `QPACKEncoder.maxOutstandingSections`, `QPACKEncoder+Dynamic.swift`; `HTTP3SecurityAuditTests.qpackEncoderBoundsUnacknowledgedSections` |
| QPACK encoder/decoder stream parsers exit cleanly on truncated instructions; truncated DATA frames fail at FIN with `H3_FRAME_ERROR` | RFC 9204 §4.3/§4.4, RFC 9114 §7.1; CVE-2026-25667 (CWE-400), CVE-2026-90678 (CWE-130) | `QPACKDecoder+Dynamic`, `QPACKEncoder+DecoderStream`, `HTTP3Connection.finishRequest`; `HTTP3SecurityAuditTests` |
| ACK-only packets are not retained by loss recovery | CVE-2026-63075 class | `PortableQUICSendState.sealControlPacket` |
| Client verifies the IP literal it dialed against the certificate's IP SANs | CWE-295; CVE-2025-4947 class | `PortableQUICEndToEndTests.ipLiteralMustMatchCertificate` |
| The portable server's session map resists hash flooding: keyed by the peer address (`PeerKey`, synthesized `Hashable`), hashed by Swift's `Hasher`, which is seeded randomly per process, so colliding keys cannot be precomputed. Setting `SWIFT_DETERMINISTIC_HASHING` disables the seeding; never set it in production | CWE-407; CVE-2025-24947, CVE-2025-29908 class (unseeded connection-ID tables) | `PortableQUICServerTransport.State.sessions` |

### TLS 1.3 key exchange (portable stack, `HTTPTLS`)
| Defense | Reference | Location / test |
|---|---|---|
| Hybrid post-quantum groups (X25519MLKEM768, SecP256r1MLKEM768) come first where ML-KEM is available; a client that lists one but shares only a classical group gets a HelloRetryRequest for the hybrid share, at the cost of a round trip; a client that lists none is served classically | RFC 8446 §4.2.8, §4.1.4; draft-ietf-tls-ecdhe-mlkem | `TLSServerConnection.selectGroup`, `TLSDefaults.groups`; `PostQuantumKeyExchangeTests.negotiation` |
| `postQuantumOnly` restricts negotiation to post-quantum hybrid groups and rejects classical-only peers; pairing it with Network.framework (which exposes no group selection) fails with `TransportError.unsupported` on servers or `HTTPClientError.tlsFailed` on clients | RFC 8446 §4.1.1; draft-ietf-tls-ecdhe-mlkem | `TLSServerConfiguration.postQuantumOnly`, `TLSClientConfiguration.postQuantumOnly`, `TransportTLS.postQuantumOnly`, `HTTPClientConfiguration.postQuantumOnly`; `PostQuantumKeyExchangeTests.postQuantumOnlyRejectsClassical`, `NetworkFrameworkTLSTests.postQuantumOnlyRejected`, `PortableQUICPostQuantumTests` |
| Opt-in FIPS 204 ML-DSA TLS 1.3 `CertificateVerify` signing and verification (`mldsa65` / `mldsa87`) for private PKIs, binding the leaf SPKI's RFC 9881 algorithm OID to the negotiated scheme (excluded from defaults unless opted in) | FIPS 204; RFC 9881; draft-ietf-tls-mldsa | `TLSMLDSAPrivateKey`, `TLSSignatureScheme.mldsa65`/`.mldsa87`, `TLSECDSACertificateVerifier.verifyMLDSA`; `PostQuantumSignatureTests` |
| Encrypted TLS 1.3 records enforce `application_data` (`0x17`) outer `content_type` and bind byte 0 in AEAD AAD | RFC 8446 §5.2; CVE-2026-16317 (CWE-354) | `TLSRecordLayer.processRecord`, `TLSRecordProtector.openAEAD`; `TLS13SecurityAuditTests.encryptedRecordRejectsTamperedOuterContentType` |
| QUIC `HelloRetryRequest` is emitted at Initial level (`0`) and carries QUIC transport parameters cleanly across CH1 → HRR → CH2 | RFC 9001 §4.1.3, §8.2; CVE-2026-16318 (CWE-401) | `TLSServerConnection+ClientHello.swift`; `TLS13SecurityAuditTests.quicTransportParametersSurviveHelloRetryRequest` |
| Zero-length SNI extension, empty `server_name_list`, and zero-length `host_name` are rejected with `decode_error` | RFC 6066 §3; CVE-2026-44452 (CWE-125) | `TLSClientHello.parseServerName`; `TLS13SecurityAuditTests.malformedSNIRejected` |
| SNI identity selection folds DNS host names case-insensitively in ASCII across both pure-Swift `HTTPTLS` and BoringSSL shims, preventing case-variant fallback to the default identity | RFC 6066 §3, RFC 4343; CVE-2026-53622 (CWE-288) | `TLSIdentityCatalog`, `CHTTPBoringSSLShims` (`strcasecmp`); `TLS13SecurityAuditTests.sniSelectionIsASCIICaseInsensitive` |

### Audit-driven hardening (2026-06-22)
Traced in `docs/audit/2026-06-22-standards-and-improvements-audit.md`:
`SO_NOSIGPIPE` on every POSIX socket so a peer RST mid-`write` cannot kill the process (T-F1,
POSIX.1-2017); a WebSocket `Origin` allowlist hook against cross-site WebSocket hijacking (WS-F1,
RFC 6455 §10.2 / CWE-1385); an HPACK field-**count** cap closing the header-count bomb (HP-F1,
RFC 9113 §8.2.3); a **resumable chunked decoder** removing the O(n²) re-decode DoS, plus a
chunk-extension bound and trailer-field validation (H1-F1/F2/F3, RFC 9112 §7.1.1/§7.1.2); a global
connection ceiling `maxConnections` (T-F2); kqueue `EINTR`/`EAGAIN` parity (T-F3); a pinned TLS
**max** version with a configurable, 1.3-default range (T-F5, BCP 195); reject `Transfer-Encoding`
on HTTP/1.0 + unknown TE → 501 (H1-F5); and outbound WebSocket Close-code validation (WS-F6, §7.4.1).
On the HTTP/2 engine: a unified **time-windowed abuse budget** that decays over `streamResetInterval`
and charges *server-emitted* RST_STREAM, closing the **MadeYouReset** bypass (H2-F1/F2, CVE-2025-8671 /
CVE-2023-44487); trailers scoped and validated as **stream** errors (H2-F2/F3/F5, §8.1); and a frame on
a closed stream reported as **STREAM_CLOSED** via a bounded recently-closed-id set (F1, §5.1).

### Deep hardening (2026-06-25)
Traced in `docs/audit/2026-06-25-deep-hardening-audit.md`:
- **Secure-by-default limits.** `maxConnections` / `maxConnectionsPerClient` were dropped to
  65 536 / 1 024 (from 1 048 576, which defanged the global/per-client caps) and again to 16 384 / 64
  by CR-F15 below; `maxConcurrentStreams` stays a bounded 128. `HTTPLimits.highThroughput` restores
  the permissive ceilings for trusted/benchmark use; `HTTPLimits.hardened` tightens them further
  (CWE-770).
- **Chunked body-phase buffer bounded.** An endless chunk-size / chunk-ext / trailer line with no CRLF
  is failed closed by a per-line bound (`ChunkedBodyDecoder.readLine`) rather than buffered without
  limit (RFC 9112 §7.1; CWE-400/770).
- **HTTP/2 abuse budget completed.** A server-emitted REFUSED_STREAM is now charged (closing the
  concurrency-cap Rapid-Reset/MadeYouReset bypass, CVE-2025-8671 / CVE-2023-44487); zero-length DATA
  (CVE-2019-9518), PRIORITY (CVE-2019-9513), WINDOW_UPDATE-on-closed, and SETTINGS-ACK charge a separate
  `maxControlFramesPerInterval` budget (`HTTP2Connection+AbuseBudget.swift`).
- **WebSocket Origin is secure-by-default.** The default policy admits only a no-`Origin` (non-browser)
  client and rejects browser origins until allowlisted — closing the CSWSH default-open (RFC 6455 §10.2,
  CWE-346/1385; `WebSocketHandler`).
- **WebSocket text UTF-8 validated incrementally** across fragments — rejected at the first bad octet,
  not after the whole message buffers (RFC 6455 §8.1; `IncrementalUTF8Validator`).
- **Cookie attributes validated.** `SetCookie` validates `Domain`/`Path` octets + the `__Host-` /
  `__Secure-` prefix invariants; `headerValue` is fail-closed (`String?`), so an attacker-controlled
  attribute cannot inject a directive or split the header (RFC 6265bis §4.1; CWE-113).
- **CORS hardened.** `.any` never pairs a wildcard with credentials; `.allowList` does safe credentialed
  multi-origin; a reflected origin carries `Vary: Origin` (Fetch §3.2; CWE-942; `CORSMiddleware.swift`).
- **`Expect: 100-continue`** handled: an interim `100 Continue` (or `417` for an unsupported
  expectation) is sent before the body, so a compliant client no longer stalls (RFC 9110 §10.1.1).
- **HTTP/2 & HTTP/3 cross-stream body budget (post-audit).** The HTTP/2 receive window replenishes
  *while a body is still buffering* (§6.9), so the per-stream `maxBodySize` cap alone let a peer that
  opens many concurrent streams accumulate up to `maxConcurrentStreams × maxBodySize` of un-dispatched
  request body per connection. Both engines now bound the *sum* of buffered body across a connection's
  streams and release each body the moment it is dispatched, so pipelining is unaffected (RFC 9113 §6.9 /
  RFC 9114 §4.1; CWE-400/770; `HTTP2Connection+FlowControl.swift`, `HTTP3Connection+Request.swift`). The
  HTTP/3 over-budget DATA is `H3_EXCESSIVE_LOAD` — the sibling of HTTP/2's `ENHANCE_YOUR_CALM`.

Single-source-of-truth refactor: the HTTP/2 and HTTP/3 request mappers were unified into one
`HTTPCore.RequestMapper`, so the §8.3 / §4.3 pseudo-header + field validation lives in exactly one place.

### Review-driven hardening (2026-07-31 codebase review → closeout)

The security-boundary findings of `docs/audit/2026-07-31-codebase-review.md`, closed with the
commit that carries each regression test:

- **Server-asserted fields stripped at ingress** (`e05b478`; CWE-290/CWE-807): every inbound request
  loses `X-Request-ID`, `X-Session-ID`, `X-Auth-Subject` and `X-Client-Cert-Subject`
  (`HTTPFieldName.serverAsserted`) the moment its head becomes a `RequestContext`, so a handler can
  only ever read an assertion the server or its middleware actually made. The ingress regression
  suite is parameterized over the list, so an addition the strip missed fails a test.
- **In-house keyed crypto deleted in favour of swift-crypto** (`3dafd19`, then swift-crypto 4.x in
  `5daefa6`): the hand-rolled SHA-256 / HMAC / HKDF primitives are gone from `HTTPCore`; session and
  JWT signing run on `Crypto`, and key intake is **fail-closed with rotation support** — weak or
  empty key material is refused rather than accepted (`fb0d5fa`).
- **Session tokens carry their expiry inside the signature** (`c2d7f64`; R5-SEC2, CWE-613): the
  signed cookie is `<id>.<expiry>.<mac>`, verified in constant time, so an expired token cannot be
  refreshed by resending it (`SessionMiddleware.swift` documents the why).
- **HTTP/3 mandatory `:authority` enforced** (`48d1f4d`; RFC 9114 §4.3.1): a request whose scheme
  requires an authority and carries neither `:authority` nor `Host` is `H3_MESSAGE_ERROR` — closing
  the one engine-owned h3spec §4.1.3 failure.
- **Validated limits** (`21b9b32`, CR-F15) are described in the `HTTPLimits` section above.

### Mutual TLS + application authentication (G3 + G7)
Client authentication is **layered**, not either/or — the two stages compose:

1. **Transport (mutual TLS).** With `TransportTLS.clientAuth = .required` (or `.optional`), the TLS
   backbone verifies the client certificate against the `verifyPeer` trust hook (custom CA / pinning)
   *before any request is read*. The verified identity is captured at handshake and reaches handlers as
   **typed request context** — `RequestContext.connection.tlsPeerSubject` (leaf subject) and
   `.tlsPeerIdentity` (`TLSPeerIdentity`: SAN entries + DER chain) — on the h1, h2, **and** h3 paths,
   never as a wire-settable header (the request-seam rework `2f51a6f` replaced the earlier
   `X-Client-Cert-Subject` header stamp). `X-Client-Cert-Subject` itself is one of the
   **server-asserted fields stripped from every inbound request** at ingress
   (`HTTPFieldName.serverAsserted`, `e05b478`; CWE-290/CWE-807), so a handler can never read a
   client-supplied assertion of it.
2. **Application (HTTPAuth).** `BasicAuthMiddleware` / `JWTMiddleware` / `ForwardAuthMiddleware` then
   verify a principal and assert it as `X-Auth-Subject` (`HTTPFieldName.xAuthSubject`).

Both can be required at once — e.g. `.required` mTLS **and** `JWTMiddleware` — for zero-trust /
service-to-service deployments: the caller must present a trusted certificate *and* a valid token. An
authorization middleware or handler can cross-check the two identities (e.g. require
`context.connection.tlsPeerSubject` to match the JWT `sub` asserted on `X-Auth-Subject`).
`SecurityHeadersMiddleware` is independent of both layers — it stamps response hardening headers
regardless of how the client authenticated.

> The earlier caveat here — "only the leaf subject is surfaced; full SAN / chain is a follow-up" — is
> resolved: `TLSPeerIdentity` carries the SAN entries and the leaf-first DER chain, with PEM
> trust-root intake and a `chainValidator(roots:)` seam for custom-CA validation (shipped `6735dd5`,
> 2026-07-02).

## Pending (tracked)

These are **not yet enforced** — do not rely on them until the referenced milestone lands.

| Gap | Attack | Plan |
|---|---|---|
| **QUIC**: Retry is opt-in (`addressValidation`), and no NEW_TOKEN is issued | with Retry off, spoofed-source Initial floods hold half-open state until the handshake deadline | enable `.aboveSessions(n)` where floods are expected; NEW_TOKEN (RFC 9000 §8.1.3) |
| **transport(portableTLS)**: the blocking accept loop still `usleep`s its `EMFILE`/`ENFILE` back-off inline | FD-pressure latency on that backbone only | give it the timer-based re-arm the kqueue/epoll loops already have (`PortableTLSTransport.swift`, the last remaining inline `usleep`) |

> Resolved since the first review (now implemented): the kqueue parked-continuation leak — T-F7,
> `KqueueEventLoop.closeDescriptor` now drains and invokes both parked handlers after `close`, so a
> cancelled receive resumes on `EBADF` instead of hanging; the POSIX accept-error back-off — T-F8 /
> F-EMFILE, `POSIXSocket` now merely *classifies* the error as `.backoff` and the kqueue and epoll
> transports each re-arm from a dedicated `backoffQueue` via `asyncAfter`, off every I/O-bearing queue;
> per-client **and** global connection caps; the
> CONTINUATION flood guard (CVE-2024-27316); the h1 header-accumulation cap; the HTTP/2 Rapid-Reset
> *counter*, `maxConcurrentStreams`, and inbound flow control; TLS/ALPN with a TLS 1.3 floor **and**
> pinned ceiling, plus **strict ALPN rejection** over TLS (F-ALPN — refuse a connection that negotiated
> neither `h2` nor `http/1.1`, ALPACA-class; RFC 7301 §3.2); **dual-stack IPv6 + configurable `listen`
> backlog** on the POSIX backbones (T-F12/T-F14); decompression bounds (gzip middleware); and the
> 2026-06-22 audit-driven items above.

## Reporting a Vulnerability

Report security issues privately via [GitHub Security Advisories](https://github.com/g-cqd/AemiHTTP/security/advisories/new).
Do not open public issues with exploit details or sensitive material. Include the commit or version, platform, and a minimal reproduction.

### Response targets (best-effort, solo maintainer)

| Milestone | Best-effort target |
| --- | --- |
| Private acknowledgement | Within **7–14 days** |
| Initial triage & severity confirmation | Within **30 days** |
| Fix & advisory — **Critical** | Within **30 days** (sooner when actively exploited) |
| Fix & advisory — **High** | Within **60–90 days** |
| Fix — **Medium / Low** | Next scheduled release, as time permits |
