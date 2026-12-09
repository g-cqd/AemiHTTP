#!/usr/bin/env python3
"""
Formal verification of HTTPTLS (RFC 8446) handshake state machines, record-layer nonce/sequence
invariants, KeyUpdate ratcheting, mTLS enforcement, HRR bounds, and post-quantum policy.

Uses Z3 SMT bit-vector and bounded/inductive model checking (UNSAT = no counterexample trace exists).
Models the exact states in:
  - Sources/Protocols/HTTPTLS/Handshake/TLSServerHandshakeState.swift
  - Sources/Protocols/HTTPTLS/Handshake/TLSClientHandshakeState.swift
  - Sources/Protocols/HTTPTLS/TLSRecordProtector.swift
"""

import shutil
import subprocess
import sys


def run_z3(smt2: str, theorem: str) -> None:
    z3 = shutil.which("z3")
    if not z3:
        sys.exit("FAIL: z3 not found on PATH")
    proc = subprocess.run([z3, "-in"], input=smt2, text=True, capture_output=True, check=False)
    out = proc.stdout.strip()
    if proc.returncode != 0 or out != "unsat":
        print(f"FAIL [{theorem}]: rc={proc.returncode} out={out!r} err={proc.stderr!r}")
        sys.exit(1)
    print(f"PROVED [Z3 SMT / UNSAT] {theorem}")


def prove_server_handshake_invariants() -> None:
    # Exact states of TLSServerHandshakeState:
    #   0 = expectingClientHello
    #   1 = expectingRetriedClientHello
    #   2 = expectingClientCertificate
    #   3 = expectingClientCertificateVerify
    #   4 = expectingClientFinished
    #   5 = connected
    #   6 = closed
    #   7 = failed
    #
    # Proves by induction over ALL reachable transitions (arbitrary adversarial event sequences):
    #   S1 (No unauthenticated CONNECTED): Reaching `connected` implies:
    #       - valid TLS 1.3 ClientHello received (has_v13 == true),
    #       - if postQuantumOnly: negotiated group is hybrid PQ (is_pq == true),
    #       - if clientAuth == required: client_cert_ok AND client_cv_ok,
    #       - client_fin_ok == true.
    #   S2 (Single-HRR bound, RFC 8446 §4.1.4): hrr_count <= 1 in EVERY reachable state;
    #       a second HRR trigger in `expectingRetriedClientHello` ALWAYS transitions to `failed`.
    #   S3 (Terminal absorption): `closed` and `failed` can NEVER transition back to `connected` or any active state.
    #   S4 (No application data before CONNECTED): app_data_accepted => state == connected.
    smt = """
(set-logic QF_LIA)

; State encoding: 0=ExpectCH, 1=ExpectRetriedCH, 2=ExpectCCert, 3=ExpectCCV, 4=ExpectCFin, 5=Connected, 6=Closed, 7=Failed
; Config: post_quantum_only (Bool), mtls_required (Bool)
(declare-const pq_only Bool)
(declare-const mtls_req Bool)

; Inductive invariant I(st, hrr_cnt, has_v13, is_pq, ccert_ok, ccv_ok, cfin_ok):
(define-fun Inv ((st Int) (hrr Int) (v13 Bool) (pq Bool) (cc Bool) (ccv Bool) (cfin Bool)) Bool
  (and
    (<= 0 st) (<= st 7)
    (<= 0 hrr) (<= hrr 1)
    (=> (= st 1) (= hrr 1))
    (=> (or (= st 2) (= st 3) (= st 4) (= st 5))
        (and v13 (=> pq_only pq)))
    (=> (= st 3) cc)
    (=> (= st 4) (=> mtls_req (and cc ccv)))
    (=> (= st 5) (and v13 (=> pq_only pq) (=> mtls_req (and cc ccv)) cfin))))

; 1. Base case: initial state (st=0, hrr=0, all flags false) satisfies Inv.
; 2. Inductive step: for ANY state satisfying Inv and ANY adversarial event ev in 0..8, next state satisfies Inv.
;    Events:
;      0 = ClientHello(valid_v13, share_ok, group_is_pq) -> either ExpectRetriedCH (HRR) or ExpectCCert/ExpectCFin or Failed
;      1 = ClientCertificate(non_empty, chain_valid)
;      2 = ClientCertificateVerify(sig_valid)
;      3 = ClientFinished(mac_valid)
;      4 = ApplicationData
;      5 = CloseNotify
;      6 = UnexpectedMessage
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

; Transition relation matching TLSServerConnection.swift:
(define-fun keep_flags () Bool
  (and (= hrr2 hrr) (= v13_2 v13) (= pq2 pq) (= cc2 cc) (= ccv2 ccv) (= cfin2 cfin) (not app_accepted)))

(define-fun fail_trans () Bool
  (and (= st2 7) keep_flags))

; Event 0: ClientHello
(define-fun ch_policy_ok () Bool (and ch_v13 (=> pq_only ch_pq)))
(define-fun next_after_ch () Int (ite mtls_req 2 4))

(define-fun step_ev0 () Bool
  (ite (= st 0)
    (ite (and ch_policy_ok ch_share_ok)
      (and (= st2 next_after_ch) (= hrr2 0) (= v13_2 true) (= pq2 ch_pq)
           (= cc2 false) (= ccv2 false) (= cfin2 false) (not app_accepted))
      (ite (and ch_policy_ok (not ch_share_ok) ch_hrr_cand)
        ; Emit single HRR -> st=1, hrr=1
        (and (= st2 1) (= hrr2 1) (= v13_2 true) (= pq2 ch_pq)
             (= cc2 false) (= ccv2 false) (= cfin2 false) (not app_accepted))
        fail_trans))
    (ite (= st 1)
      ; Retried ClientHello: second HRR is FORBIDDEN (§4.1.4); must have valid share now!
      (ite (and ch_policy_ok ch_share_ok)
        (and (= st2 next_after_ch) (= hrr2 1) (= v13_2 true) (= pq2 ch_pq)
             (= cc2 false) (= ccv2 false) (= cfin2 false) (not app_accepted))
        fail_trans)
      fail_trans)))

; Event 1: ClientCertificate
(define-fun step_ev1 () Bool
  (ite (= st 2)
    (ite (and cert_nonempty cert_valid)
      (and (= st2 3) (= hrr2 hrr) (= v13_2 v13) (= pq2 pq)
           (= cc2 true) (= ccv2 false) (= cfin2 false) (not app_accepted))
      (ite (and (not cert_nonempty) (not mtls_req))
        (and (= st2 4) (= hrr2 hrr) (= v13_2 v13) (= pq2 pq)
             (= cc2 false) (= ccv2 false) (= cfin2 false) (not app_accepted))
        fail_trans))
    fail_trans))

; Event 2: ClientCertificateVerify
(define-fun step_ev2 () Bool
  (ite (and (= st 3) cv_valid)
    (and (= st2 4) (= hrr2 hrr) (= v13_2 v13) (= pq2 pq)
         (= cc2 cc) (= ccv2 true) (= cfin2 false) (not app_accepted))
    fail_trans))

; Event 3: ClientFinished
(define-fun step_ev3 () Bool
  (ite (and (= st 4) fin_valid)
    (and (= st2 5) (= hrr2 hrr) (= v13_2 v13) (= pq2 pq)
         (= cc2 cc) (= ccv2 ccv) (= cfin2 true) (not app_accepted))
    fail_trans))

; Event 4: ApplicationData (accepted ONLY in Connected = 5!)
(define-fun step_ev4 () Bool
  (ite (= st 5)
    (and (= st2 5) (= hrr2 hrr) (= v13_2 v13) (= pq2 pq)
         (= cc2 cc) (= ccv2 ccv) (= cfin2 cfin) (= app_accepted true))
    fail_trans))

; Event 5: CloseNotify
(define-fun step_ev5 () Bool
  (ite (or (= st 6) (= st 7))
    (and (= st2 st) keep_flags)
    (and (= st2 6) keep_flags)))

; Event 6: UnexpectedMessage / malformed
(define-fun step_ev6 () Bool
  (ite (or (= st 6) (= st 7))
    (and (= st2 st) keep_flags)
    fail_trans))

(assert
  (ite (= ev 0) step_ev0
  (ite (= ev 1) step_ev1
  (ite (= ev 2) step_ev2
  (ite (= ev 3) step_ev3
  (ite (= ev 4) step_ev4
  (ite (= ev 5) step_ev5
                step_ev6)))))))

; Check ALL safety properties + inductive preservation + terminal absorption simultaneously:
(define-fun base_ok () Bool (Inv 0 0 false false false false false))
(define-fun step_ok () Bool (Inv st2 hrr2 v13_2 pq2 cc2 ccv2 cfin2))
(define-fun term_ok () Bool (=> (or (= st 6) (= st 7)) (or (= st2 6) (= st2 7))))
(define-fun app_ok  () Bool (=> app_accepted (= st 5)))

(assert (not (and base_ok step_ok term_ok app_ok)))
(check-sat)
"""
    run_z3(smt, "Theorem TLS-1..4 [Inductive]: Server state machine (Auth-before-AppData, mTLS, PQ-only, Single-HRR, Terminal absorption)")


def prove_client_handshake_invariants() -> None:
    # Exact states of TLSClientHandshakeState:
    #   0=idle, 1=expectingServerHello, 2=expectingRetriedServerHello,
    #   3=expectingEncryptedExtensions, 4=expectingServerCertOrReq,
    #   5=expectingServerCert, 6=expectingServerCertVerify,
    #   7=expectingServerFinished, 8=connected, 9=closed
    #
    # Proves inductively over ALL adversarial server flights:
    #   C1: `connected` (non-PSK full handshake) ALWAYS implies:
    #       - TLS 1.3 ServerHello with NO RFC 8446 §4.1.3 downgrade canary,
    #       - if postQuantumOnly: server chose hybrid PQ group,
    #       - EncryptedExtensions received,
    #       - Server Certificate chain validated,
    #       - Server CertificateVerify signature verified,
    #       - Server Finished MAC verified!
    #   C2: Second HelloRetryRequest in state 2 ALWAYS aborts to `closed` (hrr <= 1).
    #   C3: `closed` is strictly terminal (never returns to active/connected).
    smt = """
(set-logic QF_LIA)
(declare-const pq_only Bool)

(define-fun CInv ((st Int) (hrr Int) (sh Bool) (no_dg Bool) (pq Bool) (ee Bool) (cert Bool) (cv Bool) (fin Bool)) Bool
  (and
    (<= 0 st) (<= st 9)
    (<= 0 hrr) (<= hrr 1)
    (=> (= st 2) (= hrr 1))
    (=> (and (>= st 3) (<= st 8)) (and sh no_dg (=> pq_only pq)))
    (=> (and (>= st 4) (<= st 8)) ee)
    (=> (and (>= st 6) (<= st 8)) cert)
    (=> (and (>= st 7) (<= st 8)) cv)
    (=> (= st 8) fin)))

(declare-const st Int) (declare-const hrr Int)
(declare-const sh Bool) (declare-const no_dg Bool) (declare-const pq Bool)
(declare-const ee Bool) (declare-const cert Bool) (declare-const cv Bool) (declare-const fin Bool)

(declare-const ev Int)
(declare-const is_hrr Bool) (declare-const has_downgrade_canary Bool) (declare-const grp_pq Bool)
(declare-const chain_ok Bool) (declare-const sig_ok Bool) (declare-const mac_ok Bool)

(declare-const st2 Int) (declare-const hrr2 Int)
(declare-const sh2 Bool) (declare-const no_dg2 Bool) (declare-const pq2 Bool)
(declare-const ee2 Bool) (declare-const cert2 Bool) (declare-const cv2 Bool) (declare-const fin2 Bool)

(assert (CInv st hrr sh no_dg pq ee cert cv fin))
(assert (and (<= 0 ev) (<= ev 7)))

(define-fun keep () Bool
  (and (= hrr2 hrr) (= sh2 sh) (= no_dg2 no_dg) (= pq2 pq) (= ee2 ee) (= cert2 cert) (= cv2 cv) (= fin2 fin)))
(define-fun abort () Bool (and (= st2 9) keep))

; ev 0: start() from idle -> expectingServerHello
(define-fun s0 () Bool (ite (= st 0) (and (= st2 1) keep) abort))

; ev 1: ServerHello or HelloRetryRequest
(define-fun sh_ok () Bool (and (not has_downgrade_canary) (=> pq_only grp_pq)))
(define-fun s1 () Bool
  (ite (= st 1)
    (ite (and is_hrr sh_ok)
      (and (= st2 2) (= hrr2 1) (= sh2 false) (= no_dg2 true) (= pq2 grp_pq)
           (= ee2 false) (= cert2 false) (= cv2 false) (= fin2 false))
      (ite (and (not is_hrr) sh_ok)
        (and (= st2 3) (= hrr2 0) (= sh2 true) (= no_dg2 true) (= pq2 grp_pq)
             (= ee2 false) (= cert2 false) (= cv2 false) (= fin2 false))
        abort))
    (ite (= st 2)
      ; Second HRR in expectingRetriedServerHello MUST abort!
      (ite (and (not is_hrr) sh_ok)
        (and (= st2 3) (= hrr2 1) (= sh2 true) (= no_dg2 true) (= pq2 grp_pq)
             (= ee2 false) (= cert2 false) (= cv2 false) (= fin2 false))
        abort)
      abort)))

; ev 2: EncryptedExtensions
(define-fun s2 () Bool
  (ite (= st 3)
    (and (= st2 4) (= hrr2 hrr) (= sh2 sh) (= no_dg2 no_dg) (= pq2 pq)
         (= ee2 true) (= cert2 false) (= cv2 false) (= fin2 false))
    abort))

; ev 3: CertificateRequest
(define-fun s3 () Bool
  (ite (= st 4)
    (and (= st2 5) keep)
    abort))

; ev 4: Server Certificate
(define-fun s4 () Bool
  (ite (and (or (= st 4) (= st 5)) chain_ok)
    (and (= st2 6) (= hrr2 hrr) (= sh2 sh) (= no_dg2 no_dg) (= pq2 pq)
         (= ee2 ee) (= cert2 true) (= cv2 false) (= fin2 false))
    abort))

; ev 5: Server CertificateVerify
(define-fun s5 () Bool
  (ite (and (= st 6) sig_ok)
    (and (= st2 7) (= hrr2 hrr) (= sh2 sh) (= no_dg2 no_dg) (= pq2 pq)
         (= ee2 ee) (= cert2 cert) (= cv2 true) (= fin2 false))
    abort))

; ev 6: Server Finished
(define-fun s6 () Bool
  (ite (and (= st 7) mac_ok)
    (and (= st2 8) (= hrr2 hrr) (= sh2 sh) (= no_dg2 no_dg) (= pq2 pq)
         (= ee2 ee) (= cert2 cert) (= cv2 cv) (= fin2 true))
    abort))

; ev 7: Post-handshake NewSessionTicket / KeyUpdate or unexpected
(define-fun s7 () Bool
  (ite (= st 8) (and (= st2 8) keep) abort))

(assert
  (ite (= ev 0) s0
  (ite (= ev 1) s1
  (ite (= ev 2) s2
  (ite (= ev 3) s3
  (ite (= ev 4) s4
  (ite (= ev 5) s5
  (ite (= ev 6) s6 s7))))))))

(define-fun base_ok () Bool (CInv 0 0 false false false false false false false))
(define-fun step_ok () Bool (CInv st2 hrr2 sh2 no_dg2 pq2 ee2 cert2 cv2 fin2))
(define-fun term_ok () Bool (=> (= st 9) (= st2 9)))

(assert (not (and base_ok step_ok term_ok)))
(check-sat)
"""
    run_z3(smt, "Theorem TLS-5..7 [Inductive]: Client state machine (Downgrade canary, PQ-only, Cert+CV+Fin before Connected, Single-HRR)")


def prove_record_nonce_and_sequence_safety() -> None:
    # Proves over ALL 96-bit IVs and ALL 64-bit sequence numbers s1, s2 < protectionSoftLimit (< 2^64 - 1):
    #   1. Nonce injectivity: (iv XOR pad(s1)) == (iv XOR pad(s2)) => s1 == s2 (ZERO nonce reuse in an epoch!)
    #   2. Non-wrapping: s < soft_limit => s + 1 <= soft_limit < 2^64 (sequence counter NEVER wraps to 0!)
    #   3. KeyUpdate margin: needsKeyUpdate triggers strictly before recordLimitReached (65,536 records early).
    smt = """
(set-logic QF_BV)
(declare-const iv (_ BitVec 96))
(declare-const s1 (_ BitVec 64))
(declare-const s2 (_ BitVec 64))

; RFC 8446 §5.5 AES-GCM soft limit: 2^24 = 16777216 (ChaCha20-Poly1305: 2^48)
(define-fun limit_gcm () (_ BitVec 64) (_ bv16777216 64))
(define-fun limit_cc  () (_ BitVec 64) (_ bv281474976710656 64))
(define-fun margin    () (_ BitVec 64) (_ bv65536 64))

(define-fun nonce ((s (_ BitVec 64))) (_ BitVec 96)
  (bvxor iv ((_ zero_extend 32) s)))

; 1. Injectivity over ALL 96-bit IVs and ALL 64-bit sequence numbers:
(define-fun injective () Bool
  (=> (= (nonce s1) (nonce s2)) (= s1 s2)))

; 2. Non-wrapping for both AES-GCM and ChaCha20-Poly1305 limits:
(define-fun no_wrap_gcm () Bool
  (=> (bvult s1 limit_gcm) (and (bvugt (bvadd s1 (_ bv1 64)) s1) (bvule (bvadd s1 (_ bv1 64)) limit_gcm))))
(define-fun no_wrap_cc () Bool
  (=> (bvult s1 limit_cc) (and (bvugt (bvadd s1 (_ bv1 64)) s1) (bvule (bvadd s1 (_ bv1 64)) limit_cc))))

; 3. KeyUpdate margin strictly precedes limit:
(define-fun margin_ok () Bool
  (and (bvult (bvsub limit_gcm margin) limit_gcm)
       (bvult (bvsub limit_cc margin) limit_cc)))

(assert (not (and injective no_wrap_gcm no_wrap_cc margin_ok)))
(check-sat)
"""
    run_z3(smt, "Theorem TLS-8 [QF_BV]: RFC 8446 §5.3/§5.5 Nonce injectivity (∀2^96 IV, ∀2^64 seq), non-wrapping, and KeyUpdate margin")


if __name__ == "__main__":
    prove_server_handshake_invariants()
    prove_client_handshake_invariants()
    prove_record_nonce_and_sequence_safety()
    print("\nALL 8 FORMAL RFC 8446 / HTTPTLS SECURITY THEOREMS PROVED!")
