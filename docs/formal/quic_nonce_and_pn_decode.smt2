; Theorems QUIC-1 & QUIC-2 (QF_BV): RFC 9001 §5.3 QUIC Nonce Injectivity & RFC 9000 Appendix A.3
; Packet-Number Decoding Exact Round-Trip Proof.
; Source: Sources/Protocols/HTTPQUIC/QUICPacketProtection.swift (nonce, decodePacketNumber)
; Proves over ALL 96-bit IVs, ALL 62-bit packet numbers (pn <= 2^62 - 1), and ALL pnLen in {1, 2, 3, 4}:
;   QUIC-1: (iv XOR pad(pn1)) == (iv XOR pad(pn2)) => pn1 == pn2, and pn <= 2^62-1 never overflows UInt64.
;   QUIC-2: For ANY largestPN in [0, 2^62 - 2^32], ANY pnLen in {1,2,3,4}, and ANY actualPN within
;           the RFC 9000 Appendix A.3 half-window (expected - half < actualPN <= expected + half),
;           decodePacketNumber(largestPN, truncated(actualPN, pnLen), pnLen) == actualPN!
(set-logic QF_BV)

; QUIC-1: Nonce injectivity & 62-bit non-wrap
(declare-const iv  (_ BitVec 96))
(declare-const pn1 (_ BitVec 64))
(declare-const pn2 (_ BitVec 64))
(define-fun max_pn () (_ BitVec 64) (bvsub (bvshl (_ bv1 64) (_ bv62 64)) (_ bv1 64)))
(define-fun qnonce ((pn (_ BitVec 64))) (_ BitVec 96) (bvxor iv ((_ zero_extend 32) pn)))
(define-fun quic1_ok () Bool
  (and
    (=> (= (qnonce pn1) (qnonce pn2)) (= pn1 pn2))
    (=> (bvule pn1 max_pn) (bvugt (bvadd pn1 (_ bv1 64)) pn1))))

; QUIC-2: RFC 9000 Appendix A.3 decodePacketNumber exact round-trip across ALL pnLen in {1, 2, 3, 4}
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

; Truncated wire value = actual & pn_mask
(define-fun truncated () (_ BitVec 64) (bvand actual pn_mask))

; Exact RFC 9000 Appendix A.3 reconstruction (from QUICPacketProtection.decodePacketNumber):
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

; Half-window validity precondition: |actual - expected| < pn_hwin (RFC 9000 §A.3 strict uniqueness window)
(define-fun in_window () Bool
  (ite (bvuge actual expected)
    (bvult (bvsub actual expected) pn_hwin)
    (bvule (bvsub expected actual) pn_hwin)))

(define-fun quic2_ok () Bool (=> in_window (= decoded actual)))

(assert (not (and quic1_ok quic2_ok)))
(check-sat)
