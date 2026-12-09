; Theorems TLS-5..7 (Inductive / QF_LIA): RFC 8446 Client Handshake State Machine
; Source: Sources/Protocols/HTTPTLS/Handshake/TLSClientHandshakeState.swift, TLSClientConnection.swift
; Proves inductively over ALL adversarial server flights:
;   TLS-5 (Full Server Authentication): Connected (8) implies ServerHello without downgrade canary,
;         postQuantumOnly respected, EncryptedExtensions, valid Certificate chain, valid CertificateVerify,
;         and valid Server Finished MAC.
;   TLS-6 (Single-HRR Bound): hrr_count <= 1; a second HRR ALWAYS aborts to Closed (9).
;   TLS-7 (Terminal Absorption): Closed (9) never transitions back to active/Connected.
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

(define-fun s0 () Bool (ite (= st 0) (and (= st2 1) keep) abort))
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
      (ite (and (not is_hrr) sh_ok)
        (and (= st2 3) (= hrr2 1) (= sh2 true) (= no_dg2 true) (= pq2 grp_pq)
             (= ee2 false) (= cert2 false) (= cv2 false) (= fin2 false))
        abort)
      abort)))
(define-fun s2 () Bool
  (ite (= st 3)
    (and (= st2 4) (= hrr2 hrr) (= sh2 sh) (= no_dg2 no_dg) (= pq2 pq)
         (= ee2 true) (= cert2 false) (= cv2 false) (= fin2 false))
    abort))
(define-fun s3 () Bool (ite (= st 4) (and (= st2 5) keep) abort))
(define-fun s4 () Bool
  (ite (and (or (= st 4) (= st 5)) chain_ok)
    (and (= st2 6) (= hrr2 hrr) (= sh2 sh) (= no_dg2 no_dg) (= pq2 pq)
         (= ee2 ee) (= cert2 true) (= cv2 false) (= fin2 false))
    abort))
(define-fun s5 () Bool
  (ite (and (= st 6) sig_ok)
    (and (= st2 7) (= hrr2 hrr) (= sh2 sh) (= no_dg2 no_dg) (= pq2 pq)
         (= ee2 ee) (= cert2 cert) (= cv2 true) (= fin2 false))
    abort))
(define-fun s6 () Bool
  (ite (and (= st 7) mac_ok)
    (and (= st2 8) (= hrr2 hrr) (= sh2 sh) (= no_dg2 no_dg) (= pq2 pq)
         (= ee2 ee) (= cert2 cert) (= cv2 cv) (= fin2 true))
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

(define-fun base_ok () Bool (CInv 0 0 false false false false false false false))
(define-fun step_ok () Bool (CInv st2 hrr2 sh2 no_dg2 pq2 ee2 cert2 cv2 fin2))
(define-fun term_ok () Bool (=> (= st 9) (= st2 9)))

(assert (not (and base_ok step_ok term_ok)))
(check-sat)
