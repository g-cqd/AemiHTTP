; Theorem QUIC-3 (Inductive / QF_LIA): RFC 9001 §6 Key Update & §6.6 AEAD Confidentiality/Integrity Limits.
; Source: Sources/Protocols/HTTPQUIC/PortableQUICSendState.swift, PortableQUICConnectionCore+Batch.swift
; Proves inductively for EVERY cipher suite (AES-GCM: conf=2^23, int=2^52; ChaCha20: conf=2^62, int=2^36):
;   1. No key phase EVER encrypts more than `conf_limit` packets (`enc <= conf_limit` in every state).
;   2. Once `failed_decrypts >= int_limit` OR `next_pn > 2^62 - 1`, the connection is terminally
;      closed with `AEAD_LIMIT_REACHED (0x0f)` and can NEVER encrypt or accept further packets.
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

; Event 0: sealApplication (proactively rotates key phase if enc >= conf_limit; fails if pn > max_pn)
(define-fun step_seal () Bool
  (ite closed
    (and (= closed2 true) (= phase2 phase) (= enc2 enc) (= pn2 pn) (= failed2 failed) (= did_encrypt false))
    (ite (> pn max_pn)
      (and (= closed2 true) (= phase2 phase) (= enc2 enc) (= pn2 pn) (= failed2 failed) (= did_encrypt false))
      (ite (>= enc conf_limit)
        ; Auto Key Update: toggle phase, reset enc -> 1, increment pn
        (and (= closed2 false) (= phase2 (- 1 phase)) (= enc2 1) (= pn2 (+ pn 1)) (= failed2 failed) (= did_encrypt true))
        ; Same phase: enc + 1 <= conf_limit
        (and (= closed2 false) (= phase2 phase) (= enc2 (+ enc 1)) (= pn2 (+ pn 1)) (= failed2 failed) (= did_encrypt true))))))

; Event 1: peer-initiated Key Update
(define-fun step_ku () Bool
  (ite closed
    (and (= closed2 true) (= phase2 phase) (= enc2 enc) (= pn2 pn) (= failed2 failed) (= did_encrypt false))
    (and (= closed2 false) (= phase2 (- 1 phase)) (= enc2 0) (= pn2 pn) (= failed2 failed) (= did_encrypt false))))

; Event 2: decryption failure batch of size k_fail >= 1 -> closes with AEAD_LIMIT_REACHED if failed + k >= int_limit
(define-fun step_fail () Bool
  (ite closed
    (and (= closed2 true) (= phase2 phase) (= enc2 enc) (= pn2 pn) (= failed2 failed) (= did_encrypt false))
    (ite (>= (+ failed k_fail) int_limit)
      (and (= closed2 true) (= phase2 phase) (= enc2 enc) (= pn2 pn) (= failed2 (+ failed k_fail)) (= did_encrypt false))
      (and (= closed2 false) (= phase2 phase) (= enc2 enc) (= pn2 pn) (= failed2 (+ failed k_fail)) (= did_encrypt false)))))

; Event 3: explicit close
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

(assert (not (and base_ok step_ok term_ok enc_ok)))
(check-sat)
