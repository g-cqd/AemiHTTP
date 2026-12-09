# ADR 0021: In-House Cryptographic Kernels and BoringSSL Abstraction

- **Status:** Accepted
- **Date:** 2026-12-09
- **Context:** `HTTPTLS`, `HTTPQUIC`, `HTTPTransport/PortableTLS`, and the shared `Aemi` kernel package.

## Problem

1. **OS and third-party coupling on ML-KEM:** `HTTPTLS` previously delegated FIPS 203 `ML-KEM-768` to Apple `CryptoKit` (requiring macOS 26 / iOS 26+) or `swift-crypto` BoringSSL on Linux, leaving macOS 15–25 without post-quantum hybrid key exchange and tying Linux builds to BoringSSL.
2. **BoringSSL in `HTTPQUIC` and per-packet AEAD overhead:** `HTTPQUIC` depended on `_CryptoExtras` (BoringSSL) solely for single-block AES-ECB QUIC header protection (RFC 9001 §5.4.3), while `TLSRecordProtector` and `QUICPacketProtection` went through generic `Crypto` wrappers that performed per-record boxing and temporary `Data` allocations.
3. **Verifiability:** Security-critical cryptographic arithmetic and TLS 1.3 state-machine invariants require machine-checked proofs and multi-backend differential testing rather than example tests alone.

## Decision

1. **Own the high-performance, constant-time symmetric & post-quantum kernels in `Aemi` (`CAemiMLKEM`/`AemiMLKEM` and `CAemiAEAD`/`AemiAEAD`):**
   - **ML-KEM (FIPS 203: 512/768/1024) & SHA-3/SHAKE (FIPS 202):** C11 constant-time scalar reference oracle + ARM64 NEON 8-lane NTT & 2-way `FEAT_SHA3` Keccak + x86-64 AVX2 16-lane NTT & 4-way Keccak, running inside `PSTATE.DIT` timing-safe scopes (`CAemiCPU`), division-free compression, strict §7.2/§7.3 validation, and constant-time implicit rejection.
   - **AEAD & QUIC Header Protection (NIST SP 800-38D AES-128/256-GCM, AES-ECB, RFC 8439 ChaCha20-Poly1305):** zero-table constant-time GF(2^8) scalar reference + ARM64 `FEAT_AES`/`FEAT_PMULL` 4-block CTR/Karatsuba GHASH & NEON 4-block ChaCha20 + x86-64 `AES-NI`/`PCLMULQDQ` & AVX2 8-block ChaCha20, with pre-expanded per-epoch key schedules and buffer-wiping authentication failures.
2. **Adopt `AemiMLKEM` and `AemiAEAD` directly in `HTTPTLS` and `HTTPQUIC`:**
   - `TLSKeyExchange` runs `ML-KEM-768` unconditionally on macOS 15+ and Linux through `AemiMLKEM`.
   - `TLSRecordProtector` and `QUICPacketProtection` run all TLS 1.3 and QUIC AEAD plus QUIC header protection through pre-expanded `AemiAEAD` keys; `_CryptoExtras` is removed from `HTTPQUIC`.
3. **Retire `Vendor/CHTTPBoringSSL` (`16 MB`) completely:**
   - Removed `Vendor/CHTTPBoringSSL`, `scripts/vendor-boringssl.sh`, the legacy `HTTP_BORINGSSL_TLS` engine, and all five BoringSSL shim files (`OpenSSLTLS.swift`, `BoringSSLServerContext.swift`, `BoringSSLChainValidator.swift`, `PortableTLSEngine.swift`, `TLSFailureEvidence.swift`).
   - Replaced `BoringSSLChainValidator` with `X509ChainValidator` backed by `HTTPTLS.TLSX509ChainValidator` (`swift-certificates`), added RFC 8446 §4.4.2/§4.4.3 client-certificate mTLS support (`clientIdentity`) to `HTTPTLS.TLSClientConnection`, and migrated all `PortableTLS` transport suites to run directly against `HTTPTLS`.
   - Remaining `swift-crypto` touchpoints in `HTTPTLS` are limited to SHA-2/HKDF, classical ECDHE/ECDSA/Ed25519, and opt-in RSA (`HTTPTLSRSA`).
4. **Formal proofs and differential testing:**
   - `Aemi/Scripts/prove-crypto-kernels.py` proves 7 algebraic, SIMD-equivalence, overflow-freedom, and constant-time invariants via Z3 SMT (`UNSAT`) and GF(2)-bilinear basis completeness over all 2^256 GHASH pairs.
   - `docs/formal/tls13_handshake_proof.py` proves 8 inductive and bit-vector RFC 8446 invariants for `TLSServerHandshakeState`, `TLSClientHandshakeState`, and `TLSRecordProtector` via Z3 SMT.
   - Differential test suites verify every SIMD backend bit-for-bit against its scalar oracle and live against Apple `CryptoKit` (`MLKEM768`, `MLKEM1024`, `AES.GCM`, `ChaChaPoly`).

## Measured Impact (Apple M3, Release)

- `AemiMLKEM` (`neon+sha3`) vs Apple `CryptoKit`: ML-KEM-768 KeyGen `12.95 µs` vs `37.47 µs` (**2.89×**), Encaps `13.71 µs` vs `49.41 µs` (**3.60×**), Decaps `18.66 µs` vs `52.96 µs` (**2.84×**); ML-KEM-1024 **3.22×–4.09×**.
- `AemiAEAD` (`arm64-aes-pmull`) vs Apple `CryptoKit` on 1,200 B QUIC packets: AES-128-GCM `sealInto` `546 ns` vs `1,261 ns` (**2.31×**), `openInto` `499 ns` vs `1,248 ns` (**2.50×**).
- End-to-end HTTP/3 client (`Benchmarking/Clients/run.py`, 2/2 clean rounds vs `URLSession`): warm `81 µs` vs `239 µs` (**2.95×**), concurrent `21,057` vs `10,586 req/s` (**1.99×**), 64 MiB download `199` vs `151 MiB/s` (**1.32×**), cold `1,572 µs` vs `3,950 µs` (**2.51×**).
