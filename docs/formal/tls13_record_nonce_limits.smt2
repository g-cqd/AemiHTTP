; Theorem TLS-8 (QF_BV): RFC 8446 §5.3/§5.5 Record Nonce Injectivity, Non-Wrapping & KeyUpdate Margin.
; Source: Sources/Protocols/HTTPTLS/TLSRecordProtector.swift
; Proves over ALL 96-bit IVs and ALL 64-bit sequence numbers s1, s2:
;   1. Nonce injectivity: (iv XOR pad(s1)) == (iv XOR pad(s2)) => s1 == s2 (ZERO nonce reuse)
;   2. Sequence counter never wraps under both AES-GCM (2^24) and ChaCha20-Poly1305 (2^48) limits
;   3. KeyUpdate margin (65,536) triggers strictly before hard recordLimitReached.
(set-logic QF_BV)
(declare-const iv (_ BitVec 96))
(declare-const s1 (_ BitVec 64))
(declare-const s2 (_ BitVec 64))

(define-fun limit_gcm () (_ BitVec 64) (_ bv16777216 64))
(define-fun limit_cc  () (_ BitVec 64) (_ bv281474976710656 64))
(define-fun margin    () (_ BitVec 64) (_ bv65536 64))

(define-fun nonce ((s (_ BitVec 64))) (_ BitVec 96) (bvxor iv ((_ zero_extend 32) s)))

(define-fun injective () Bool (=> (= (nonce s1) (nonce s2)) (= s1 s2)))
(define-fun no_wrap_gcm () Bool
  (=> (bvult s1 limit_gcm) (and (bvugt (bvadd s1 (_ bv1 64)) s1) (bvule (bvadd s1 (_ bv1 64)) limit_gcm))))
(define-fun no_wrap_cc () Bool
  (=> (bvult s1 limit_cc) (and (bvugt (bvadd s1 (_ bv1 64)) s1) (bvule (bvadd s1 (_ bv1 64)) limit_cc))))
(define-fun margin_ok () Bool
  (and (bvult (bvsub limit_gcm margin) limit_gcm) (bvult (bvsub limit_cc margin) limit_cc)))

(assert (not (and injective no_wrap_gcm no_wrap_cc margin_ok)))
(check-sat)
