; GENERATED FILE — Source of truth: docs/formal/specs/protocol_models.json
; Theorem QUIC-3 (Inductive / QF_LIA): RFC 9001 §6 Key Update & §6.6 AEAD Confidentiality/Integrity Limits.
; Source: Sources/Protocols/HTTPQUIC/PortableQUICSendState+Handshake.swift, QUICPacketProtection.swift
(set-logic QF_LIA)

(declare-const conf_limit Int)
(declare-const int_limit  Int)
(define-fun max_pn () Int 4611686018427387903) ; 2^62 - 1

; Valid suite parameters (AES-GCM or ChaCha20-Poly1305)
(assert (or (and (= conf_limit 8388608) (= int_limit 4503599627370496))
            (and (= conf_limit 4611686018427387904) (= int_limit 68719476736))))

; State: (closed: Bool, key_phase: Int in {0,1}, enc: Int, next_pn: Int, failed: Int)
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
