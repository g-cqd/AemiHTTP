#!/usr/bin/env python3
"""
Single-source formal model & Swift code generator for AemiHTTP (TLS 1.3 & QUIC v1).

Reads `docs/formal/specs/protocol_models.json` and deterministically emits:
  1. `Sources/Protocols/HTTPTLS/Handshake/TLSHandshakeAutomaton+Generated.swift`
  2. `Sources/Protocols/HTTPQUIC/QUICAeadLimits+Generated.swift`
  3. All 5 standalone SMT-LIB2 specifications in `docs/formal/*.smt2` (with built-in
     non-vacuity `sat` witness + `unsat` safety theorem).

Pass `--check` in CI to verify every generated file matches the canonical spec byte-for-byte.
"""

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SPEC_PATH = ROOT / "docs/formal/specs/protocol_models.json"


def swift_int(n: int) -> str:
    return f"{n:_}"


def transition_masks(states: list[str], transitions: list[list[str]]) -> list[int]:
    idx = {name: i for i, name in enumerate(states)}
    masks = [0] * len(states)
    for a, b in transitions:
        masks[idx[a]] |= 1 << idx[b]
    return masks


def gen_tls_swift(spec: dict) -> str:
    rec = spec["tls13_record_limits"]
    srv = spec["tls13_server_handshake"]
    cli = spec["tls13_client_handshake"]

    srv_idx_cases = "\n".join(
        f"            case .{st}:\n                {i}" for i, st in enumerate(srv["states"])
    )
    srv_masks = ", ".join(f"0x{m:04X}" for m in transition_masks(srv["states"], srv["transitions"]))

    cli_idx_cases = "\n".join(
        f"            case .{st}:\n                {i}" for i, st in enumerate(cli["states"])
    )
    cli_masks = ", ".join(f"0x{m:04X}" for m in transition_masks(cli["states"], cli["transitions"]))

    return f"""//
//  TLSHandshakeAutomaton+Generated.swift
//  HTTPTLS
//
//  GENERATED FILE — DO NOT EDIT BY HAND.
//  Source of truth: `docs/formal/specs/protocol_models.json`
//  Regenerate with: `python3 scripts/generate-formal-models.py`
//

internal import Contracts

/// RFC 8446 §5.5 record-layer protection limits generated from the formal protocol specification.
enum TLSRecordFormalLimits {{
    /// AES-128-GCM / AES-256-GCM soft record limit (⌊2^24.5⌋ full-size records, RFC 8446 §5.5).
    static let aesGcmSoftLimit: UInt64 = {swift_int(rec["aesGcmSoftLimit"])}
    /// ChaCha20-Poly1305 soft record limit (below 2^64 - 1 hard sequence bound, RFC 8446 §5.5).
    static let chaChaSoftLimit: UInt64 = {swift_int(rec["chaChaSoftLimit"])}
    /// Proactive KeyUpdate lead margin before hard ``TLSRecordError/recordLimitReached``.
    static let keyUpdateMargin: UInt64 = {swift_int(rec["keyUpdateMargin"])}
}}

extension TLSServerHandshakeState: FormalAutomatonState {{
    private static let allowedTransitionMasks: [UInt16] = [
        {srv_masks}
    ]

    private var formalOrdinal: Int {{
        switch self {{
{srv_idx_cases}
        }}
    }}

    /// Whether transitioning from `self` to `next` is permitted by the formally verified
    /// RFC 8446 §A.2 server handshake automaton (`docs/formal/tls13_server_handshake.smt2`).
    ///
    @Proof(.realizes, .smt2("tls13_server_handshake"))
    public func canTransition(to next: Self) -> Bool {{
        (Self.allowedTransitionMasks[formalOrdinal] & (UInt16(1) << next.formalOrdinal)) != 0
    }}
}}

extension TLSClientHandshakeState: FormalAutomatonState {{
    /// Whether `self` is an absorbing terminal state (`.closed`).
    public var isTerminal: Bool {{
        self == .closed
    }}

    private static let allowedTransitionMasks: [UInt16] = [
        {cli_masks}
    ]

    private var formalOrdinal: Int {{
        switch self {{
{cli_idx_cases}
        }}
    }}

    /// Whether transitioning from `self` to `next` is permitted by the formally verified
    /// RFC 8446 §A.1 client handshake automaton (`docs/formal/tls13_client_handshake.smt2`).
    ///
    @Proof(.realizes, .smt2("tls13_client_handshake"))
    public func canTransition(to next: Self) -> Bool {{
        (Self.allowedTransitionMasks[formalOrdinal] & (UInt16(1) << next.formalOrdinal)) != 0
    }}
}}
"""


def gen_quic_swift(spec: dict) -> str:
    q = spec["quic_aead_limits"]
    return f"""//
//  QUICAeadLimits+Generated.swift
//  HTTPQUIC
//
//  GENERATED FILE — DO NOT EDIT BY HAND.
//  Source of truth: `docs/formal/specs/protocol_models.json`
//  Regenerate with: `python3 scripts/generate-formal-models.py`
//

/// RFC 9000 §12.3 & RFC 9001 §6.6 packet-number and AEAD safety bounds generated from the
/// canonical formal specification (`docs/formal/quic_aead_limits_and_key_update.smt2`).
///
internal import Contracts

@Proof(.realizes, .smt2("quic_aead_limits_and_key_update"))
enum QUICFormalLimits {{
    /// RFC 9000 §12.3 maximum valid packet number (`2^62 - 1`).
    static let maxPacketNumber: UInt64 = {swift_int(q["maxPacketNumber"])}
    /// RFC 9001 §6.6 AES-GCM confidentiality limit (`2^23` encrypted packets per key phase).
    static let aesGcmConfidentialityLimit: UInt64 = {swift_int(q["aesGcmConfidentialityLimit"])}
    /// RFC 9001 §6.6 ChaCha20-Poly1305 confidentiality limit (`2^62` encrypted packets per key phase).
    static let chaChaConfidentialityLimit: UInt64 = {swift_int(q["chaChaConfidentialityLimit"])}
    /// RFC 9001 §6.6 AES-GCM integrity limit (`2^52` failed decryptions per connection).
    static let aesGcmIntegrityLimit: UInt64 = {swift_int(q["aesGcmIntegrityLimit"])}
    /// RFC 9001 §6.6 ChaCha20-Poly1305 integrity limit (`2^36` failed decryptions per connection).
    static let chaChaIntegrityLimit: UInt64 = {swift_int(q["chaChaIntegrityLimit"])}
    /// RFC 9000 §20.1 `AEAD_LIMIT_REACHED` transport error code (`0x0f`).
    static let aeadLimitReachedRawValue: UInt64 = {swift_int(q["aeadLimitReachedRawValue"])}
}}
"""


def gen_tls_record_smt(spec: dict) -> str:
    rec = spec["tls13_record_limits"]
    return f"""; GENERATED FILE — Source of truth: docs/formal/specs/protocol_models.json
; Theorem TLS-8 (QF_BV): RFC 8446 §5.3/§5.5 Record Nonce Injectivity, Non-Wrapping & KeyUpdate Margin.
; Source: Sources/Protocols/HTTPTLS/TLSRecordProtector.swift, TLSCipherSuite.swift
(set-logic QF_BV)
(declare-const iv (_ BitVec 96))
(declare-const s1 (_ BitVec 64))
(declare-const s2 (_ BitVec 64))

(define-fun limit_gcm () (_ BitVec 64) (_ bv{rec["aesGcmSoftLimit"]} 64))
(define-fun limit_cc  () (_ BitVec 64) (_ bv{rec["chaChaSoftLimit"]} 64))
(define-fun margin    () (_ BitVec 64) (_ bv{rec["keyUpdateMargin"]} 64))

(define-fun nonce ((s (_ BitVec 64))) (_ BitVec 96) (bvxor iv ((_ zero_extend 32) s)))

(define-fun injective () Bool (=> (= (nonce s1) (nonce s2)) (= s1 s2)))
(define-fun no_wrap_gcm () Bool
  (=> (bvult s1 limit_gcm) (and (bvugt (bvadd s1 (_ bv1 64)) s1) (bvule (bvadd s1 (_ bv1 64)) limit_gcm))))
(define-fun no_wrap_cc () Bool
  (=> (bvult s1 limit_cc) (and (bvugt (bvadd s1 (_ bv1 64)) s1) (bvule (bvadd s1 (_ bv1 64)) limit_cc))))
(define-fun margin_ok () Bool
  (and (bvult (bvsub limit_gcm margin) limit_gcm) (bvult (bvsub limit_cc margin) limit_cc)))

; 1. Non-vacuity witness: preconditions are satisfiable (expected: sat)
(check-sat)

; 2. Safety theorem: zero counterexamples exist (expected: unsat)
(push 1)
(assert (not (and injective no_wrap_gcm no_wrap_cc margin_ok)))
(check-sat)
(pop 1)
"""


def gen_quic_aead_smt(spec: dict) -> str:
    q = spec["quic_aead_limits"]
    return f"""; GENERATED FILE — Source of truth: docs/formal/specs/protocol_models.json
; Theorem QUIC-3 (Inductive / QF_LIA): RFC 9001 §6 Key Update & §6.6 AEAD Confidentiality/Integrity Limits.
; Source: Sources/Protocols/HTTPQUIC/PortableQUICSendState+Handshake.swift, QUICPacketProtection.swift
(set-logic QF_LIA)

(declare-const conf_limit Int)
(declare-const int_limit  Int)
(define-fun max_pn () Int {q["maxPacketNumber"]}) ; 2^62 - 1

; Valid suite parameters (AES-GCM or ChaCha20-Poly1305)
(assert (or (and (= conf_limit {q["aesGcmConfidentialityLimit"]}) (= int_limit {q["aesGcmIntegrityLimit"]}))
            (and (= conf_limit {q["chaChaConfidentialityLimit"]}) (= int_limit {q["chaChaIntegrityLimit"]}))))

; State: (closed: Bool, key_phase: Int in {{0,1}}, enc: Int, next_pn: Int, failed: Int)
(define-fun QInv ((closed Bool) (phase Int) (enc Int) (pn Int) (failed Int)) Bool
  (and
    (or (= phase 0) (= phase 1))
    (<= 0 enc) (<= enc conf_limit)
    (<= 0 pn)  (<= pn (+ max_pn 1))
    (<= 0 failed)
    (=> (not closed) (< failed int_limit))))

(declare-const closed Bool) (declare-const phase Int) (declare-const enc Int)
(declare-const pn Int) (declare-const failed Int)

(declare-const ev Int) ; 0=seal_1rtt, 1=peer_key_update, 2=recv_auth_fail(k>=1), 3=close
(declare-const k_fail Int)

(declare-const closed2 Bool) (declare-const phase2 Int) (declare-const enc2 Int)
(declare-const pn2 Int) (declare-const failed2 Int)
(declare-const did_encrypt Bool)

(assert (QInv closed phase enc pn failed))
(assert (and (<= 0 ev) (<= ev 3)))
(assert (>= k_fail 1))

(define-fun step_seal () Bool
  (ite closed
    (and (= closed2 true) (= phase2 phase) (= enc2 enc) (= pn2 pn) (= failed2 failed) (= did_encrypt false))
    (ite (> pn max_pn)
      (and (= closed2 true) (= phase2 phase) (= enc2 enc) (= pn2 pn) (= failed2 failed) (= did_encrypt false))
      (ite (>= enc conf_limit)
        (and (= closed2 false) (= phase2 (- 1 phase)) (= enc2 1) (= pn2 (+ pn 1)) (= failed2 failed) (= did_encrypt true))
        (and (= closed2 false) (= phase2 phase) (= enc2 (+ enc 1)) (= pn2 (+ pn 1)) (= failed2 failed) (= did_encrypt true))))))

(define-fun step_ku () Bool
  (ite closed
    (and (= closed2 true) (= phase2 phase) (= enc2 enc) (= pn2 pn) (= failed2 failed) (= did_encrypt false))
    (and (= closed2 false) (= phase2 (- 1 phase)) (= enc2 0) (= pn2 pn) (= failed2 failed) (= did_encrypt false))))

(define-fun step_fail () Bool
  (ite closed
    (and (= closed2 true) (= phase2 phase) (= enc2 enc) (= pn2 pn) (= failed2 failed) (= did_encrypt false))
    (ite (>= (+ failed k_fail) int_limit)
      (and (= closed2 true) (= phase2 phase) (= enc2 enc) (= pn2 pn) (= failed2 (+ failed k_fail)) (= did_encrypt false))
      (and (= closed2 false) (= phase2 phase) (= enc2 enc) (= pn2 pn) (= failed2 (+ failed k_fail)) (= did_encrypt false)))))

(define-fun step_close () Bool
  (and (= closed2 true) (= phase2 phase) (= enc2 enc) (= pn2 pn) (= failed2 failed) (= did_encrypt false)))

(assert
  (ite (= ev 0) step_seal
  (ite (= ev 1) step_ku
  (ite (= ev 2) step_fail step_close))))

(define-fun base_ok () Bool (QInv false 0 0 0 0))
(define-fun step_ok () Bool (QInv closed2 phase2 enc2 pn2 failed2))
(define-fun term_ok () Bool (=> closed (and closed2 (not did_encrypt))))
(define-fun enc_ok  () Bool (=> did_encrypt (and (not closed) (<= enc2 conf_limit) (<= pn max_pn))))

; 1. Non-vacuity witness: preconditions are satisfiable (expected: sat)
(check-sat)

; 2. Safety theorem: zero counterexamples exist (expected: unsat)
(push 1)
(assert (not (and base_ok step_ok term_ok enc_ok)))
(check-sat)
(pop 1)
"""


def gen_quic_nonce_smt(spec: dict) -> str:
    q = spec["quic_aead_limits"]
    return f"""; GENERATED FILE — Source of truth: docs/formal/specs/protocol_models.json
; Theorems QUIC-1 & QUIC-2 (QF_BV): RFC 9001 §5.3 QUIC Nonce Injectivity & RFC 9000 Appendix A.3
; Packet-Number Decoding Exact Round-Trip Proof.
; Source: Sources/Protocols/HTTPQUIC/QUICPacketProtection.swift (nonce, decodePacketNumber)
(set-logic QF_BV)

(declare-const iv  (_ BitVec 96))
(declare-const pn1 (_ BitVec 64))
(declare-const pn2 (_ BitVec 64))
(define-fun max_pn () (_ BitVec 64) (_ bv{q["maxPacketNumber"]} 64))
(define-fun qnonce ((pn (_ BitVec 64))) (_ BitVec 96) (bvxor iv ((_ zero_extend 32) pn)))
(define-fun quic1_ok () Bool
  (and
    (=> (= (qnonce pn1) (qnonce pn2)) (= pn1 pn2))
    (=> (bvule pn1 max_pn) (bvugt (bvadd pn1 (_ bv1 64)) pn1))))

(declare-const largest (_ BitVec 64))
(declare-const actual  (_ BitVec 64))
(declare-const pn_len  (_ BitVec 64))

(assert (and (bvule (_ bv1 64) pn_len) (bvule pn_len (_ bv4 64))))
(assert (bvule largest (bvsub max_pn (bvshl (_ bv1 64) (_ bv32 64)))))
(assert (bvule actual max_pn))

(define-fun expected () (_ BitVec 64) (bvadd largest (_ bv1 64)))
(define-fun pn_nbits () (_ BitVec 64) (bvshl pn_len (_ bv3 64)))
(define-fun pn_win   () (_ BitVec 64) (bvshl (_ bv1 64) pn_nbits))
(define-fun pn_hwin  () (_ BitVec 64) (bvlshr pn_win (_ bv1 64)))
(define-fun pn_mask  () (_ BitVec 64) (bvsub pn_win (_ bv1 64)))

(define-fun truncated () (_ BitVec 64) (bvand actual pn_mask))

(define-fun cand () (_ BitVec 64) (bvor (bvand expected (bvnot pn_mask)) truncated))
(define-fun decoded () (_ BitVec 64)
  (ite (and (bvule cand expected)
            (bvugt (bvsub expected cand) pn_hwin)
            (bvult cand (bvsub (bvshl (_ bv1 64) (_ bv62 64)) pn_win)))
    (bvadd cand pn_win)
    (ite (and (bvugt cand expected)
              (bvuge (bvsub cand expected) pn_hwin)
              (bvuge cand pn_win))
      (bvsub cand pn_win)
      cand)))

(define-fun in_window () Bool
  (ite (bvuge actual expected)
    (bvult (bvsub actual expected) pn_hwin)
    (bvule (bvsub expected actual) pn_hwin)))

(define-fun quic2_ok () Bool (=> in_window (= decoded actual)))

; 1. Non-vacuity witness: preconditions are satisfiable (expected: sat)
(check-sat)

; 2. Safety theorem: zero counterexamples exist (expected: unsat)
(push 1)
(assert (not (and quic1_ok quic2_ok)))
(check-sat)
(pop 1)
"""


def gen_tls_server_smt(spec: dict) -> str:
    srv = spec["tls13_server_handshake"]
    idx = {s: i for i, s in enumerate(srv["states"])}
    edges = "\n".join(
        f"    (and (= a {idx[a]}) (= b {idx[b]}))" for a, b in srv["transitions"]
    )
    return f"""; GENERATED FILE — Source of truth: docs/formal/specs/protocol_models.json
; Theorems TLS-1..4 (Inductive / QF_LIA): RFC 8446 Server Handshake State Machine
; Source: Sources/Protocols/HTTPTLS/Handshake/TLSHandshakeAutomaton+Generated.swift
; Also proves every guarded transition step respects the generated `canTransition(to:)` edge table.
(set-logic QF_LIA)

(declare-const pq_only Bool)
(declare-const mtls_req Bool)

(define-fun allowed_edge ((a Int) (b Int)) Bool
  (or
{edges}
  ))

(define-fun Inv ((st Int) (hrr Int) (v13 Bool) (pq Bool) (cc Bool) (ccv Bool) (cfin Bool)) Bool
  (and
    (<= 0 st) (<= st {len(srv["states"]) - 1})
    (<= 0 hrr) (<= hrr 1)
    (=> (= st {idx["expectingRetriedClientHello"]}) (= hrr 1))
    (=> (or (= st {idx["expectingClientCertificate"]}) (= st {idx["expectingClientCertificateVerify"]})
            (= st {idx["expectingClientFinished"]}) (= st {idx["connected"]}))
        (and v13 (=> pq_only pq)))
    (=> (= st {idx["expectingClientCertificateVerify"]}) cc)
    (=> (= st {idx["expectingClientFinished"]}) (=> mtls_req (and cc ccv)))
    (=> (= st {idx["connected"]}) (and v13 (=> pq_only pq) (=> mtls_req (and cc ccv)) cfin))))

(declare-const st Int) (declare-const hrr Int)
(declare-const v13 Bool) (declare-const pq Bool)
(declare-const cc Bool) (declare-const ccv Bool) (declare-const cfin Bool)

(declare-const ev Int)
(declare-const ch_v13 Bool) (declare-const ch_share_ok Bool) (declare-const ch_pq Bool) (declare-const ch_hrr_cand Bool)
(declare-const cert_nonempty Bool) (declare-const cert_valid Bool)
(declare-const cv_valid Bool) (declare-const fin_valid Bool)

(declare-const st2 Int) (declare-const hrr2 Int)
(declare-const v13_2 Bool) (declare-const pq2 Bool)
(declare-const cc2 Bool) (declare-const ccv2 Bool) (declare-const cfin2 Bool)
(declare-const app_accepted Bool)

(assert (Inv st hrr v13 pq cc ccv cfin))
(assert (and (<= 0 ev) (<= ev 6)))

(define-fun keep_flags () Bool
  (and (= hrr2 hrr) (= v13_2 v13) (= pq2 pq) (= cc2 cc) (= ccv2 ccv) (= cfin2 cfin) (not app_accepted)))
(define-fun fail_trans () Bool (and (= st2 {idx["failed"]}) keep_flags))
(define-fun ch_policy_ok () Bool (and ch_v13 (=> pq_only ch_pq)))
(define-fun next_after_ch () Int (ite mtls_req {idx["expectingClientCertificate"]} {idx["expectingClientFinished"]}))

(define-fun step_ev0 () Bool
  (ite (= st {idx["expectingClientHello"]})
    (ite (and ch_policy_ok ch_share_ok)
      (and (= st2 next_after_ch) (= hrr2 0) (= v13_2 true) (= pq2 ch_pq)
           (= cc2 false) (= ccv2 false) (= cfin2 false) (not app_accepted))
      (ite (and ch_policy_ok (not ch_share_ok) ch_hrr_cand)
        (and (= st2 {idx["expectingRetriedClientHello"]}) (= hrr2 1) (= v13_2 true) (= pq2 ch_pq)
             (= cc2 false) (= ccv2 false) (= cfin2 false) (not app_accepted))
        fail_trans))
    (ite (= st {idx["expectingRetriedClientHello"]})
      (ite (and ch_policy_ok ch_share_ok)
        (and (= st2 next_after_ch) (= hrr2 1) (= v13_2 true) (= pq2 ch_pq)
             (= cc2 false) (= ccv2 false) (= cfin2 false) (not app_accepted))
        fail_trans)
      (ite (= st {idx["closed"]}) (and (= st2 {idx["closed"]}) keep_flags) fail_trans))))

(define-fun step_ev1 () Bool
  (ite (= st {idx["expectingClientCertificate"]})
    (ite (and cert_nonempty cert_valid)
      (and (= st2 {idx["expectingClientCertificateVerify"]}) (= hrr2 hrr) (= v13_2 v13) (= pq2 pq)
           (= cc2 (and cert_nonempty cert_valid)) (= ccv2 false) (= cfin2 false) (not app_accepted))
      (ite (and (not cert_nonempty) (not mtls_req))
        (and (= st2 {idx["expectingClientFinished"]}) (= hrr2 hrr) (= v13_2 v13) (= pq2 pq)
             (= cc2 false) (= ccv2 false) (= cfin2 false) (not app_accepted))
        fail_trans))
    (ite (= st {idx["closed"]}) (and (= st2 {idx["closed"]}) keep_flags) fail_trans)))

(define-fun step_ev2 () Bool
  (ite (and (= st {idx["expectingClientCertificateVerify"]}) cv_valid)
    (and (= st2 {idx["expectingClientFinished"]}) (= hrr2 hrr) (= v13_2 v13) (= pq2 pq)
         (= cc2 cc) (= ccv2 cv_valid) (= cfin2 false) (not app_accepted))
    (ite (= st {idx["closed"]}) (and (= st2 {idx["closed"]}) keep_flags) fail_trans)))

(define-fun step_ev3 () Bool
  (ite (and (= st {idx["expectingClientFinished"]}) fin_valid)
    (and (= st2 {idx["connected"]}) (= hrr2 hrr) (= v13_2 v13) (= pq2 pq)
         (= cc2 cc) (= ccv2 ccv) (= cfin2 fin_valid) (not app_accepted))
    (ite (= st {idx["closed"]}) (and (= st2 {idx["closed"]}) keep_flags) fail_trans)))

(define-fun step_ev4 () Bool
  (ite (= st {idx["connected"]})
    (and (= st2 {idx["connected"]}) (= hrr2 hrr) (= v13_2 v13) (= pq2 pq)
         (= cc2 cc) (= ccv2 ccv) (= cfin2 cfin) (= app_accepted true))
    (ite (= st {idx["closed"]}) (and (= st2 {idx["closed"]}) keep_flags) fail_trans)))

(define-fun step_ev5 () Bool
  (ite (or (= st {idx["closed"]}) (= st {idx["failed"]})) (and (= st2 st) keep_flags) (and (= st2 {idx["closed"]}) keep_flags)))

(define-fun step_ev6 () Bool
  (ite (or (= st {idx["closed"]}) (= st {idx["failed"]})) (and (= st2 st) keep_flags) fail_trans))

(assert
  (ite (= ev 0) step_ev0
  (ite (= ev 1) step_ev1
  (ite (= ev 2) step_ev2
  (ite (= ev 3) step_ev3
  (ite (= ev 4) step_ev4
  (ite (= ev 5) step_ev5 step_ev6)))))))

(define-fun base_ok () Bool (Inv {idx["expectingClientHello"]} 0 false false false false false))
(define-fun step_ok () Bool (Inv st2 hrr2 v13_2 pq2 cc2 ccv2 cfin2))
(define-fun edge_ok () Bool (allowed_edge st st2))
(define-fun term_ok () Bool (=> (or (= st {idx["closed"]}) (= st {idx["failed"]})) (or (= st2 {idx["closed"]}) (= st2 {idx["failed"]}))))
(define-fun app_ok  () Bool (=> app_accepted (= st {idx["connected"]})))

; 1. Non-vacuity witness: preconditions are satisfiable (expected: sat)
(check-sat)

; 2. Safety theorem: zero counterexamples exist (expected: unsat)
(push 1)
(assert (not (and base_ok step_ok edge_ok term_ok app_ok)))
(check-sat)
(pop 1)
"""


def gen_tls_client_smt(spec: dict) -> str:
    cli = spec["tls13_client_handshake"]
    idx = {s: i for i, s in enumerate(cli["states"])}
    edges = "\n".join(
        f"    (and (= a {idx[a]}) (= b {idx[b]}))" for a, b in cli["transitions"]
    )
    return f"""; GENERATED FILE — Source of truth: docs/formal/specs/protocol_models.json
; Theorems TLS-5..7 (Inductive / QF_LIA): RFC 8446 Client Handshake State Machine (Full & PSK Resumption)
; Source: Sources/Protocols/HTTPTLS/Handshake/TLSHandshakeAutomaton+Generated.swift
; Also proves every guarded transition step respects the generated `canTransition(to:)` edge table.
(set-logic QF_LIA)
(declare-const pq_only Bool)

(define-fun allowed_edge ((a Int) (b Int)) Bool
  (or
{edges}
  ))

(define-fun CInv ((st Int) (hrr Int) (sh Bool) (no_dg Bool) (pq Bool) (resumed Bool) (ee Bool) (cert Bool) (cv Bool) (fin Bool)) Bool
  (and
    (<= 0 st) (<= st {len(cli["states"]) - 1})
    (<= 0 hrr) (<= hrr 1)
    (=> (= st {idx["expectingRetriedServerHello"]}) (= hrr 1))
    (=> (and (>= st {idx["expectingEncryptedExtensions"]}) (<= st {idx["connected"]})) (and sh no_dg (=> pq_only pq)))
    (=> (and (>= st {idx["expectingServerCertificateOrRequest"]}) (<= st {idx["connected"]})) ee)
    (=> (and (>= st {idx["expectingServerCertificateVerify"]}) (<= st {idx["connected"]})) (or resumed cert))
    (=> (and (>= st {idx["expectingServerFinished"]}) (<= st {idx["connected"]})) (or resumed (and cert cv)))
    (=> (= st {idx["connected"]}) (and fin (or resumed (and cert cv))))))

(declare-const st Int) (declare-const hrr Int)
(declare-const sh Bool) (declare-const no_dg Bool) (declare-const pq Bool) (declare-const resumed Bool)
(declare-const ee Bool) (declare-const cert Bool) (declare-const cv Bool) (declare-const fin Bool)

(declare-const ev Int)
(declare-const is_hrr Bool) (declare-const has_downgrade_canary Bool) (declare-const grp_pq Bool)
(declare-const sh_resumed Bool) (declare-const chain_ok Bool) (declare-const sig_ok Bool) (declare-const mac_ok Bool)

(declare-const st2 Int) (declare-const hrr2 Int)
(declare-const sh2 Bool) (declare-const no_dg2 Bool) (declare-const pq2 Bool) (declare-const resumed2 Bool)
(declare-const ee2 Bool) (declare-const cert2 Bool) (declare-const cv2 Bool) (declare-const fin2 Bool)

(assert (CInv st hrr sh no_dg pq resumed ee cert cv fin))
(assert (and (<= 0 ev) (<= ev 7)))

(define-fun keep () Bool
  (and (= hrr2 hrr) (= sh2 sh) (= no_dg2 no_dg) (= pq2 pq) (= resumed2 resumed)
       (= ee2 ee) (= cert2 cert) (= cv2 cv) (= fin2 fin)))
(define-fun abort () Bool (and (= st2 {idx["closed"]}) keep))

(define-fun s0 () Bool (ite (= st {idx["idle"]}) (and (= st2 {idx["expectingServerHello"]}) keep) abort))
(define-fun sh_ok () Bool (and (not has_downgrade_canary) (=> pq_only grp_pq)))
(define-fun s1 () Bool
  (ite (= st {idx["expectingServerHello"]})
    (ite (and is_hrr sh_ok)
      (and (= st2 {idx["expectingRetriedServerHello"]}) (= hrr2 1) (= sh2 false) (= no_dg2 true) (= pq2 grp_pq)
           (= resumed2 false) (= ee2 false) (= cert2 false) (= cv2 false) (= fin2 false))
      (ite (and (not is_hrr) sh_ok)
        (and (= st2 {idx["expectingEncryptedExtensions"]}) (= hrr2 0) (= sh2 true) (= no_dg2 true) (= pq2 grp_pq)
             (= resumed2 sh_resumed) (= ee2 false) (= cert2 false) (= cv2 false) (= fin2 false))
        abort))
    (ite (= st {idx["expectingRetriedServerHello"]})
      (ite (and (not is_hrr) sh_ok)
        (and (= st2 {idx["expectingEncryptedExtensions"]}) (= hrr2 1) (= sh2 true) (= no_dg2 true) (= pq2 grp_pq)
             (= resumed2 sh_resumed) (= ee2 false) (= cert2 false) (= cv2 false) (= fin2 false))
        abort)
      abort)))
(define-fun s2 () Bool
  (ite (= st {idx["expectingEncryptedExtensions"]})
    (and (= st2 (ite resumed {idx["expectingServerFinished"]} {idx["expectingServerCertificateOrRequest"]}))
         (= hrr2 hrr) (= sh2 sh) (= no_dg2 no_dg) (= pq2 pq) (= resumed2 resumed)
         (= ee2 true) (= cert2 false) (= cv2 false) (= fin2 false))
    abort))
(define-fun s3 () Bool
  (ite (= st {idx["expectingServerCertificateOrRequest"]}) (and (= st2 {idx["expectingServerCertificate"]}) keep) abort))
(define-fun s4 () Bool
  (ite (and (or (= st {idx["expectingServerCertificateOrRequest"]}) (= st {idx["expectingServerCertificate"]})) chain_ok)
    (and (= st2 {idx["expectingServerCertificateVerify"]}) (= hrr2 hrr) (= sh2 sh) (= no_dg2 no_dg) (= pq2 pq)
         (= resumed2 resumed) (= ee2 ee) (= cert2 chain_ok) (= cv2 false) (= fin2 false))
    abort))
(define-fun s5 () Bool
  (ite (and (= st {idx["expectingServerCertificateVerify"]}) sig_ok)
    (and (= st2 {idx["expectingServerFinished"]}) (= hrr2 hrr) (= sh2 sh) (= no_dg2 no_dg) (= pq2 pq)
         (= resumed2 resumed) (= ee2 ee) (= cert2 cert) (= cv2 sig_ok) (= fin2 false))
    abort))
(define-fun s6 () Bool
  (ite (and (= st {idx["expectingServerFinished"]}) mac_ok)
    (and (= st2 {idx["connected"]}) (= hrr2 hrr) (= sh2 sh) (= no_dg2 no_dg) (= pq2 pq)
         (= resumed2 resumed) (= ee2 ee) (= cert2 cert) (= cv2 cv) (= fin2 mac_ok))
    abort))
(define-fun s7 () Bool (ite (= st {idx["connected"]}) (and (= st2 {idx["connected"]}) keep) abort))

(assert
  (ite (= ev 0) s0
  (ite (= ev 1) s1
  (ite (= ev 2) s2
  (ite (= ev 3) s3
  (ite (= ev 4) s4
  (ite (= ev 5) s5
  (ite (= ev 6) s6 s7))))))))

(define-fun base_ok () Bool (CInv {idx["idle"]} 0 false false false false false false false false))
(define-fun step_ok () Bool (CInv st2 hrr2 sh2 no_dg2 pq2 resumed2 ee2 cert2 cv2 fin2))
(define-fun edge_ok () Bool (allowed_edge st st2))
(define-fun term_ok () Bool (=> (= st {idx["closed"]}) (= st2 {idx["closed"]})))

; 1. Non-vacuity witness: preconditions are satisfiable (expected: sat)
(check-sat)

; 2. Safety theorem: zero counterexamples exist (expected: unsat)
(push 1)
(assert (not (and base_ok step_ok edge_ok term_ok)))
(check-sat)
(pop 1)
"""


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="Fail if any generated file is out of sync")
    args = parser.parse_args()

    spec = json.loads(SPEC_PATH.read_text())
    outputs = {
        ROOT / "Sources/Protocols/HTTPTLS/Handshake/TLSHandshakeAutomaton+Generated.swift": gen_tls_swift(spec),
        ROOT / "Sources/Protocols/HTTPQUIC/QUICAeadLimits+Generated.swift": gen_quic_swift(spec),
        ROOT / "docs/formal/tls13_record_nonce_limits.smt2": gen_tls_record_smt(spec),
        ROOT / "docs/formal/quic_aead_limits_and_key_update.smt2": gen_quic_aead_smt(spec),
        ROOT / "docs/formal/quic_nonce_and_pn_decode.smt2": gen_quic_nonce_smt(spec),
        ROOT / "docs/formal/tls13_server_handshake.smt2": gen_tls_server_smt(spec),
        ROOT / "docs/formal/tls13_client_handshake.smt2": gen_tls_client_smt(spec),
    }

    stale: list[str] = []
    for path, content in outputs.items():
        if args.check:
            if not path.exists() or path.read_text() != content:
                stale.append(str(path.relative_to(ROOT)))
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
            print(f"GENERATED {path.relative_to(ROOT)}")

    if args.check:
        if stale:
            print("FAIL: generated formal artifacts are out of sync with docs/formal/specs/protocol_models.json:")
            for s in stale:
                print(f"  - {s}")
            print("Run: python3 scripts/generate-formal-models.py")
            sys.exit(1)
        print(f"SYNCED [single-source codegen] {len(outputs)}/7 Swift + SMT-LIB2 artifacts match protocol_models.json")


if __name__ == "__main__":
    main()
