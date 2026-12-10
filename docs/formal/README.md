# Formal Protocol & Cryptographic Invariant Specifications (TLS 1.3 & QUIC v1)

Machine-checked SMT-LIB2 formal specifications, single-source Swift + SMT-LIB2 code generation, non-vacuity & mutant proof verification, and bidirectional Swift AST proof locking for `HTTPTLS` and `HTTPQUIC`.

## Proof-to-Code Synchronization Guarantees

To eliminate model-code drift and vacuous proofs, four layers run together via `python3 docs/formal/verify.py`:

1. **Single-source specification & codegen (`docs/formal/specs/protocol_models.json` → `scripts/generate-formal-models.py`):**
   One canonical specification generates **both**:
   - Swift state-transition tables & RFC limit constants (`Sources/Protocols/HTTPTLS/Handshake/TLSHandshakeAutomaton+Generated.swift`, `Sources/Protocols/HTTPQUIC/QUICAeadLimits+Generated.swift`), and
   - All 5 standalone SMT-LIB2 proofs (`docs/formal/*.smt2`).
   `generate-formal-models.py --check` enforces byte-for-byte freshness in CI.
2. **Compiler-enforced state confinement & `~Copyable` typestate witnesses:**
   `TLSServerConnection.state` and `TLSClientConnection.state` are `public private(set)` so no extension file can assign `state` directly; unauthenticated edges flow through `advanceState(to:)` (validated against the generated `canTransition(to:)` edge table), while authenticated transitions (`CertificateVerify → Finished` and `Finished → .connected`) require consuming a single-use `~Copyable` cryptographic witness (`VerifiedPeerCertificateVerify` / `VerifiedFinishedMAC`) whose `private init()` can only be called after signature or constant-time MAC verification succeeds.
3. **Non-vacuity witnesses + negative mutant testing (`docs/formal/verify.py`):**
   Every `.smt2` specification must return **`sat`** on its premises alone (proving non-vacuity) followed by **`unsat`** on the negated safety theorem, AND an intentional bug mutation of every `.smt2` spec must return **`sat`** (proving each spec catches real violations).
4. **Bidirectional Swift AST & SMT-LIB2 locking (`.fcheck.json` + `.fcheck-proofs.json`):**
   Security-critical declarations in `HTTPTLS` and `HTTPQUIC` carry `// @fc:proof` directives citing `smt2:...` definitions. `fcheck proofs --strict` checks **both** formal statement fingerprints (`proof-changed`) **and** trivia-insensitive Swift AST declaration fingerprints (`proof-code-changed`).

## Standalone SMT-LIB2 Specifications

| File | Logic | Properties Proved (`sat` witness + `UNSAT` + mutant caught) |
| --- | --- | --- |
| `tls13_server_handshake.smt2` | `QF_LIA` | Auth-before-AppData, mTLS & PQ-only enforcement, single-HRR bound, terminal absorption, generated `allowed_edge` conformance |
| `tls13_client_handshake.smt2` | `QF_LIA` | Full & PSK-resumed server auth ladder, downgrade-canary & PQ-only checks, single-HRR bound, terminal absorption, `allowed_edge` |
| `tls13_record_nonce_limits.smt2` | `QF_BV` | 96-bit nonce injectivity, 64-bit sequence non-wrap (`23,726,566` AES-GCM; `2⁶⁴ - 2` ChaCha20), KeyUpdate margin (`65,536`) |
| `quic_nonce_and_pn_decode.smt2` | `QF_BV` | QUIC v1 96-bit nonce injectivity, 62-bit PN ceiling non-wrap, exact RFC 9000 Appendix A.3 `decodePacketNumber` round-trip ∀`pnLen ∈ {1..4}` |
| `quic_aead_limits_and_key_update.smt2` | `QF_LIA` | RFC 9001 §6.6 confidentiality limits (`2²³`/`2⁶²`) with proactive Key Update & integrity limits (`2⁵²`/`2³⁶`) closing with `AEAD_LIMIT_REACHED` |

## Running Locally

```sh
python3 docs/formal/verify.py
python3 scripts/generate-formal-models.py --check
fcheck proofs Sources/Protocols/HTTPTLS Sources/Protocols/HTTPQUIC --strict
```

## Explicit Trusted Computing Base (TCB)

- **Directly machine-checked / structurally bound:** TLS 1.3 transition tables & RFC limits (single-source generated Swift + `.smt2`), `TLSServerConnection`/`TLSClientConnection` state confinement (`private(set)` + `advanceState`), Z3 inductive & bit-vector theorems (`sat`-witness + `unsat` + mutants), bidirectional AST body-hash lock (`.fcheck-proofs.json`), and underlying `Aemi` crypto kernels (CBMC + `_Static_assert` + binary `-O3` CFG secret-taint audit).
- **Assumed in the TCB (outside the formal proof boundary):** soundness of Z3 and Swift compiler/runtime; non-witness handshake glue (e.g. `ClientHello`/`ServerHello` extension & policy parsing, covered by RFC/adversarial test suites & `TLSFormalInvariantTests`); `swift-crypto` / `swift-certificates` X25519, P-256, RSA, and X.509 path validation; OS CSPRNG.
