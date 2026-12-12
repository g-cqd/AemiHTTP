; id: isValidQUICPacketNumber
; claim: formal contract and trap-freedom proof for QUICPacketProtection.isValidQUICPacketNumber(_:)
; expect: unsat unsat
(set-logic QF_BV)
(declare-const |pn| (_ BitVec 64))

; obligation: isValidQUICPacketNumber_ensures_1 (postcondition `implies(result, pn <= 4611686018427387903)` holds on all exit paths)
(push)
(assert (and true (not (=> (bvule |pn| (_ bv4611686018427387903 64)) (bvule |pn| (_ bv4611686018427387903 64))))))
(check-sat)
(pop)

; obligation: isValidQUICPacketNumber_ensures_2 (postcondition `implies(pn > 4611686018427387903, !result)` holds on all exit paths)
(push)
(assert (and true (not (=> (bvugt |pn| (_ bv4611686018427387903 64)) (not (bvule |pn| (_ bv4611686018427387903 64)))))))
(check-sat)
(pop)
