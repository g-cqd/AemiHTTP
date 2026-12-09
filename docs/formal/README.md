# Formal Protocol & Cryptographic Specifications (`AemiHTTP`)

Standalone SMT-LIB2 specifications verified by Z3 (`python3 docs/formal/verify.py`) covering the in-house TLS 1.3 (`HTTPTLS`) and QUIC v1 (`HTTPQUIC`) security state machines and cryptographic bounds. The underlying symmetric and post-quantum kernel proofs (`CAemiMLKEM`, `CAemiAEAD`, `CAemiArgon2`, `CAemiKernels`) live in `Aemi/docs/formal/`.

## Guarantee Matrix

| Specification | Logic / Method | Invariants Proved (`UNSAT`) | Implementation Under Proof |
|---|---|---|---|
| `tls13_server_handshake.smt2` | Inductive `QF_LIA` | Auth-before-AppData, mTLS enforcement, `postQuantumOnly` enforcement, single-HRR bound (`≤ 1`), terminal absorption | `HTTPTLS/Handshake/TLSServerHandshakeState.swift`, `TLSServerConnection.swift` |
| `tls13_client_handshake.smt2` | Inductive `QF_LIA` | Downgrade canary rejection, `postQuantumOnly`, full Cert+CertVerify+Finished before Connected, single-HRR bound, terminal absorption | `HTTPTLS/Handshake/TLSClientHandshakeState.swift`, `TLSClientConnection.swift` |
| `tls13_record_nonce_limits.smt2` | `QF_BV` | Nonce injectivity ∀2⁹⁶ IV × ∀2⁶⁴ seq, non-wrapping AES-GCM (`2²⁴`) & ChaCha20 (`2⁴⁸`) limits, KeyUpdate margin (`65,536`) | `HTTPTLS/TLSRecordProtector.swift` |
| `quic_nonce_and_pn_decode.smt2` | `QF_BV` | QUIC 62-bit packet nonce injectivity & non-wrap; RFC 9000 Appendix A.3 `decodePacketNumber` exact round-trip ∀ `pnLen ∈ {1,2,3,4}` | `HTTPQUIC/QUICPacketProtection.swift` |
| `quic_aead_limits_and_key_update.smt2` | Inductive `QF_LIA` | RFC 9001 §6 Key Update phase alternation & §6.6 AEAD confidentiality (`2²³`/`2⁶²`) + integrity (`2⁵²`/`2³⁶`) limits + terminal `AEAD_LIMIT_REACHED (0x0f)` | `HTTPQUIC/PortableQUICSendState.swift`, `PortableQUICConnectionCore+Batch.swift` |
