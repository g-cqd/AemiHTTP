; id: isValidQUICPNByteLength
; claim: formal contract and trap-freedom proof for QUICPacketProtection.isValidQUICPNByteLength(_:)
; expect: unsat unsat
(set-logic QF_BV)
(declare-const |length| (_ BitVec 64))

; obligation: isValidQUICPNByteLength_ensures_1 (postcondition `implies(result, length >= 1 && length <= 4)` holds on all exit paths)
(push)
(assert (and true (not (=> (and (bvsge |length| (_ bv1 64)) (bvsle |length| (_ bv4 64))) (and (bvsge |length| (_ bv1 64)) (bvsle |length| (_ bv4 64)))))))
(check-sat)
(pop)

; obligation: isValidQUICPNByteLength_ensures_2 (postcondition `implies(length < 1 || length > 4, !result)` holds on all exit paths)
(push)
(assert (and true (not (=> (or (bvslt |length| (_ bv1 64)) (bvsgt |length| (_ bv4 64))) (not (and (bvsge |length| (_ bv1 64)) (bvsle |length| (_ bv4 64))))))))
(check-sat)
(pop)
