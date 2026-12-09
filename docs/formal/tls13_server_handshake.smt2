; Theorems TLS-1..4 (Inductive / QF_LIA): RFC 8446 Server Handshake State Machine
; Source: Sources/Protocols/HTTPTLS/Handshake/TLSServerHandshakeState.swift, TLSServerConnection.swift
; Proves inductively over ALL reachable transitions and adversarial flights:
;   TLS-1 (Auth-before-AppData): ApplicationData accepted ONLY in Connected (state 5), which requires
;         valid TLS 1.3 ClientHello + ClientFinished MAC.
;   TLS-2 (mTLS & Post-Quantum Policy): Connected implies (mtls_req => client_cert_ok & client_cv_ok)
;         and (pq_only => hybrid PQ group negotiated).
;   TLS-3 (Single-HRR Bound, RFC 8446 §4.1.4): hrr_count <= 1 in EVERY reachable state; a second HRR
;         trigger in ExpectingRetriedClientHello ALWAYS transitions to Failed.
;   TLS-4 (Terminal Absorption): Closed (6) and Failed (7) can NEVER return to active/Connected.
(set-logic QF_LIA)

(declare-const pq_only Bool)
(declare-const mtls_req Bool)

(define-fun Inv ((st Int) (hrr Int) (v13 Bool) (pq Bool) (cc Bool) (ccv Bool) (cfin Bool)) Bool
  (and
    (<= 0 st) (<= st 7)
    (<= 0 hrr) (<= hrr 1)
    (=> (= st 1) (= hrr 1))
    (=> (or (= st 2) (= st 3) (= st 4) (= st 5)) (and v13 (=> pq_only pq)))
    (=> (= st 3) cc)
    (=> (= st 4) (=> mtls_req (and cc ccv)))
    (=> (= st 5) (and v13 (=> pq_only pq) (=> mtls_req (and cc ccv)) cfin))))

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
(define-fun fail_trans () Bool (and (= st2 7) keep_flags))
(define-fun ch_policy_ok () Bool (and ch_v13 (=> pq_only ch_pq)))
(define-fun next_after_ch () Int (ite mtls_req 2 4))

(define-fun step_ev0 () Bool
  (ite (= st 0)
    (ite (and ch_policy_ok ch_share_ok)
      (and (= st2 next_after_ch) (= hrr2 0) (= v13_2 true) (= pq2 ch_pq)
           (= cc2 false) (= ccv2 false) (= cfin2 false) (not app_accepted))
      (ite (and ch_policy_ok (not ch_share_ok) ch_hrr_cand)
        (and (= st2 1) (= hrr2 1) (= v13_2 true) (= pq2 ch_pq)
             (= cc2 false) (= ccv2 false) (= cfin2 false) (not app_accepted))
        fail_trans))
    (ite (= st 1)
      (ite (and ch_policy_ok ch_share_ok)
        (and (= st2 next_after_ch) (= hrr2 1) (= v13_2 true) (= pq2 ch_pq)
             (= cc2 false) (= ccv2 false) (= cfin2 false) (not app_accepted))
        fail_trans)
      fail_trans)))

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

(define-fun step_ev2 () Bool
  (ite (and (= st 3) cv_valid)
    (and (= st2 4) (= hrr2 hrr) (= v13_2 v13) (= pq2 pq)
         (= cc2 cc) (= ccv2 true) (= cfin2 false) (not app_accepted))
    fail_trans))

(define-fun step_ev3 () Bool
  (ite (and (= st 4) fin_valid)
    (and (= st2 5) (= hrr2 hrr) (= v13_2 v13) (= pq2 pq)
         (= cc2 cc) (= ccv2 ccv) (= cfin2 true) (not app_accepted))
    fail_trans))

(define-fun step_ev4 () Bool
  (ite (= st 5)
    (and (= st2 5) (= hrr2 hrr) (= v13_2 v13) (= pq2 pq)
         (= cc2 cc) (= ccv2 ccv) (= cfin2 cfin) (= app_accepted true))
    fail_trans))

(define-fun step_ev5 () Bool
  (ite (or (= st 6) (= st 7)) (and (= st2 st) keep_flags) (and (= st2 6) keep_flags)))

(define-fun step_ev6 () Bool
  (ite (or (= st 6) (= st 7)) (and (= st2 st) keep_flags) fail_trans))

(assert
  (ite (= ev 0) step_ev0
  (ite (= ev 1) step_ev1
  (ite (= ev 2) step_ev2
  (ite (= ev 3) step_ev3
  (ite (= ev 4) step_ev4
  (ite (= ev 5) step_ev5 step_ev6)))))))

(define-fun base_ok () Bool (Inv 0 0 false false false false false))
(define-fun step_ok () Bool (Inv st2 hrr2 v13_2 pq2 cc2 ccv2 cfin2))
(define-fun term_ok () Bool (=> (or (= st 6) (= st 7)) (or (= st2 6) (= st2 7))))
(define-fun app_ok  () Bool (=> app_accepted (= st 5)))

(assert (not (and base_ok step_ok term_ok app_ok)))
(check-sat)
