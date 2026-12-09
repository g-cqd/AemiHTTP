; GENERATED FILE — Source of truth: docs/formal/specs/protocol_models.json
; Theorem TLS-8 (QF_BV): RFC 8446 §5.3/§5.5 Record Nonce Injectivity, Non-Wrapping & KeyUpdate Margin.
; Source: Sources/Protocols/HTTPTLS/TLSRecordProtector.swift, TLSCipherSuite.swift
(set-logic QF_BV)
(declare-const iv (_ BitVec 96))
(declare-const s1 (_ BitVec 64))
(declare-const s2 (_ BitVec 64))

(define-fun limit_gcm () (_ BitVec 64) (_ bv23726566 64))
(define-fun limit_cc  () (_ BitVec 64) (_ bv18446744073709551614 64))
(define-fun margin    () (_ BitVec 64) (_ bv65536 64))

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
