; GENERATED FILE — Source of truth: docs/formal/specs/protocol_models.json
; Theorems TLS-5..7 (Inductive / QF_LIA): RFC 8446 Client Handshake State Machine (Full & PSK Resumption)
; Source: Sources/Protocols/HTTPTLS/Handshake/TLSHandshakeAutomaton+Generated.swift
; Also proves every guarded transition step respects the generated `canTransition(to:)` edge table.
(set-logic QF_LIA)
(declare-const pq_only Bool)

(define-fun allowed_edge ((a Int) (b Int)) Bool
  (or
    (and (= a 0) (= b 1))
    (and (= a 1) (= b 2))
    (and (= a 1) (= b 3))
    (and (= a 2) (= b 3))
    (and (= a 3) (= b 4))
    (and (= a 3) (= b 7))
    (and (= a 4) (= b 5))
    (and (= a 4) (= b 6))
    (and (= a 5) (= b 6))
    (and (= a 6) (= b 7))
    (and (= a 7) (= b 8))
    (and (= a 8) (= b 8))
    (and (= a 0) (= b 9))
    (and (= a 1) (= b 9))
    (and (= a 2) (= b 9))
    (and (= a 3) (= b 9))
    (and (= a 4) (= b 9))
    (and (= a 5) (= b 9))
    (and (= a 6) (= b 9))
    (and (= a 7) (= b 9))
    (and (= a 8) (= b 9))
    (and (= a 9) (= b 9))
  ))

(define-fun CInv ((st Int) (hrr Int) (sh Bool) (no_dg Bool) (pq Bool) (resumed Bool) (ee Bool) (cert Bool) (cv Bool) (fin Bool)) Bool
  (and
    (<= 0 st) (<= st 9)
    (<= 0 hrr) (<= hrr 1)
    (=> (= st 2) (= hrr 1))
    (=> (and (>= st 3) (<= st 8)) (and sh no_dg (=> pq_only pq)))
    (=> (and (>= st 4) (<= st 8)) ee)
    (=> (and (>= st 6) (<= st 8)) (or resumed cert))
    (=> (and (>= st 7) (<= st 8)) (or resumed (and cert cv)))
    (=> (= st 8) (and fin (or resumed (and cert cv))))))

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
(define-fun abort () Bool (and (= st2 9) keep))

(define-fun s0 () Bool (ite (= st 0) (and (= st2 1) keep) abort))
(define-fun sh_ok () Bool (and (not has_downgrade_canary) (=> pq_only grp_pq)))
(define-fun s1 () Bool
  (ite (= st 1)
    (ite (and is_hrr sh_ok)
      (and (= st2 2) (= hrr2 1) (= sh2 false) (= no_dg2 true) (= pq2 grp_pq)
           (= resumed2 false) (= ee2 false) (= cert2 false) (= cv2 false) (= fin2 false))
      (ite (and (not is_hrr) sh_ok)
        (and (= st2 3) (= hrr2 0) (= sh2 true) (= no_dg2 true) (= pq2 grp_pq)
             (= resumed2 sh_resumed) (= ee2 false) (= cert2 false) (= cv2 false) (= fin2 false))
        abort))
    (ite (= st 2)
      (ite (and (not is_hrr) sh_ok)
        (and (= st2 3) (= hrr2 1) (= sh2 true) (= no_dg2 true) (= pq2 grp_pq)
             (= resumed2 sh_resumed) (= ee2 false) (= cert2 false) (= cv2 false) (= fin2 false))
        abort)
      abort)))
(define-fun s2 () Bool
  (ite (= st 3)
    (and (= st2 (ite resumed 7 4))
         (= hrr2 hrr) (= sh2 sh) (= no_dg2 no_dg) (= pq2 pq) (= resumed2 resumed)
         (= ee2 true) (= cert2 false) (= cv2 false) (= fin2 false))
    abort))
(define-fun s3 () Bool
  (ite (= st 4) (and (= st2 5) keep) abort))
(define-fun s4 () Bool
  (ite (and (or (= st 4) (= st 5)) chain_ok)
    (and (= st2 6) (= hrr2 hrr) (= sh2 sh) (= no_dg2 no_dg) (= pq2 pq)
         (= resumed2 resumed) (= ee2 ee) (= cert2 chain_ok) (= cv2 false) (= fin2 false))
    abort))
(define-fun s5 () Bool
  (ite (and (= st 6) sig_ok)
    (and (= st2 7) (= hrr2 hrr) (= sh2 sh) (= no_dg2 no_dg) (= pq2 pq)
         (= resumed2 resumed) (= ee2 ee) (= cert2 cert) (= cv2 sig_ok) (= fin2 false))
    abort))
(define-fun s6 () Bool
  (ite (and (= st 7) mac_ok)
    (and (= st2 8) (= hrr2 hrr) (= sh2 sh) (= no_dg2 no_dg) (= pq2 pq)
         (= resumed2 resumed) (= ee2 ee) (= cert2 cert) (= cv2 cv) (= fin2 mac_ok))
    abort))
(define-fun s7 () Bool (ite (= st 8) (and (= st2 8) keep) abort))

(assert
  (ite (= ev 0) s0
  (ite (= ev 1) s1
  (ite (= ev 2) s2
  (ite (= ev 3) s3
  (ite (= ev 4) s4
  (ite (= ev 5) s5
  (ite (= ev 6) s6 s7))))))))

(define-fun base_ok () Bool (CInv 0 0 false false false false false false false false))
(define-fun step_ok () Bool (CInv st2 hrr2 sh2 no_dg2 pq2 resumed2 ee2 cert2 cv2 fin2))
(define-fun edge_ok () Bool (allowed_edge st st2))
(define-fun term_ok () Bool (=> (= st 9) (= st2 9)))

; 1. Non-vacuity witness: preconditions are satisfiable (expected: sat)
(check-sat)

; 2. Safety theorem: zero counterexamples exist (expected: unsat)
(push 1)
(assert (not (and base_ok step_ok edge_ok term_ok)))
(check-sat)
(pop 1)
