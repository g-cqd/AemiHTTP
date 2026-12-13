; id: encodedLength
; claim: formal contract and trap-freedom proof for QUICVarint.encodedLength(of:)
; expect: unsat unsat unsat unsat unsat
(set-logic QF_BV)
(declare-const |value| (_ BitVec 64))

; obligation: encodedLength_ensures_1 (postcondition `result == 1 || result == 2 || result == 4 || result == 8` holds on all exit paths)
(push)
(assert (or (and (bvule |value| (_ bv63 64)) (not (or (or (or (= (_ bv1 64) (_ bv1 64)) (= (_ bv1 64) (_ bv2 64))) (= (_ bv1 64) (_ bv4 64))) (= (_ bv1 64) (_ bv8 64))))) (and (and (not (bvule |value| (_ bv63 64))) (bvule |value| (_ bv16383 64))) (not (or (or (or (= (_ bv2 64) (_ bv1 64)) (= (_ bv2 64) (_ bv2 64))) (= (_ bv2 64) (_ bv4 64))) (= (_ bv2 64) (_ bv8 64))))) (and (and (and (not (bvule |value| (_ bv63 64))) (not (bvule |value| (_ bv16383 64)))) (bvule |value| (_ bv1073741823 64))) (not (or (or (or (= (_ bv4 64) (_ bv1 64)) (= (_ bv4 64) (_ bv2 64))) (= (_ bv4 64) (_ bv4 64))) (= (_ bv4 64) (_ bv8 64))))) (and (and (and (not (bvule |value| (_ bv63 64))) (not (bvule |value| (_ bv16383 64)))) (not (bvule |value| (_ bv1073741823 64)))) (not (or (or (or (= (_ bv8 64) (_ bv1 64)) (= (_ bv8 64) (_ bv2 64))) (= (_ bv8 64) (_ bv4 64))) (= (_ bv8 64) (_ bv8 64)))))))
(check-sat)
(pop)

; obligation: encodedLength_ensures_2 (postcondition `implies(value <= 63, result == 1)` holds on all exit paths)
(push)
(assert (or (and (bvule |value| (_ bv63 64)) (not (=> (bvule |value| (_ bv63 64)) (= (_ bv1 64) (_ bv1 64))))) (and (and (not (bvule |value| (_ bv63 64))) (bvule |value| (_ bv16383 64))) (not (=> (bvule |value| (_ bv63 64)) (= (_ bv2 64) (_ bv1 64))))) (and (and (and (not (bvule |value| (_ bv63 64))) (not (bvule |value| (_ bv16383 64)))) (bvule |value| (_ bv1073741823 64))) (not (=> (bvule |value| (_ bv63 64)) (= (_ bv4 64) (_ bv1 64))))) (and (and (and (not (bvule |value| (_ bv63 64))) (not (bvule |value| (_ bv16383 64)))) (not (bvule |value| (_ bv1073741823 64)))) (not (=> (bvule |value| (_ bv63 64)) (= (_ bv8 64) (_ bv1 64)))))))
(check-sat)
(pop)

; obligation: encodedLength_ensures_3 (postcondition `implies(value >= 64 && value <= 16_383, result == 2)` holds on all exit paths)
(push)
(assert (or (and (bvule |value| (_ bv63 64)) (not (=> (and (bvuge |value| (_ bv64 64)) (bvule |value| (_ bv16383 64))) (= (_ bv1 64) (_ bv2 64))))) (and (and (not (bvule |value| (_ bv63 64))) (bvule |value| (_ bv16383 64))) (not (=> (and (bvuge |value| (_ bv64 64)) (bvule |value| (_ bv16383 64))) (= (_ bv2 64) (_ bv2 64))))) (and (and (and (not (bvule |value| (_ bv63 64))) (not (bvule |value| (_ bv16383 64)))) (bvule |value| (_ bv1073741823 64))) (not (=> (and (bvuge |value| (_ bv64 64)) (bvule |value| (_ bv16383 64))) (= (_ bv4 64) (_ bv2 64))))) (and (and (and (not (bvule |value| (_ bv63 64))) (not (bvule |value| (_ bv16383 64)))) (not (bvule |value| (_ bv1073741823 64)))) (not (=> (and (bvuge |value| (_ bv64 64)) (bvule |value| (_ bv16383 64))) (= (_ bv8 64) (_ bv2 64)))))))
(check-sat)
(pop)

; obligation: encodedLength_ensures_4 (postcondition `implies(value >= 16_384 && value <= 1_073_741_823, result == 4)` holds on all exit paths)
(push)
(assert (or (and (bvule |value| (_ bv63 64)) (not (=> (and (bvuge |value| (_ bv16384 64)) (bvule |value| (_ bv1073741823 64))) (= (_ bv1 64) (_ bv4 64))))) (and (and (not (bvule |value| (_ bv63 64))) (bvule |value| (_ bv16383 64))) (not (=> (and (bvuge |value| (_ bv16384 64)) (bvule |value| (_ bv1073741823 64))) (= (_ bv2 64) (_ bv4 64))))) (and (and (and (not (bvule |value| (_ bv63 64))) (not (bvule |value| (_ bv16383 64)))) (bvule |value| (_ bv1073741823 64))) (not (=> (and (bvuge |value| (_ bv16384 64)) (bvule |value| (_ bv1073741823 64))) (= (_ bv4 64) (_ bv4 64))))) (and (and (and (not (bvule |value| (_ bv63 64))) (not (bvule |value| (_ bv16383 64)))) (not (bvule |value| (_ bv1073741823 64)))) (not (=> (and (bvuge |value| (_ bv16384 64)) (bvule |value| (_ bv1073741823 64))) (= (_ bv8 64) (_ bv4 64)))))))
(check-sat)
(pop)

; obligation: encodedLength_ensures_5 (postcondition `implies(value >= 1_073_741_824, result == 8)` holds on all exit paths)
(push)
(assert (or (and (bvule |value| (_ bv63 64)) (not (=> (bvuge |value| (_ bv1073741824 64)) (= (_ bv1 64) (_ bv8 64))))) (and (and (not (bvule |value| (_ bv63 64))) (bvule |value| (_ bv16383 64))) (not (=> (bvuge |value| (_ bv1073741824 64)) (= (_ bv2 64) (_ bv8 64))))) (and (and (and (not (bvule |value| (_ bv63 64))) (not (bvule |value| (_ bv16383 64)))) (bvule |value| (_ bv1073741823 64))) (not (=> (bvuge |value| (_ bv1073741824 64)) (= (_ bv4 64) (_ bv8 64))))) (and (and (and (not (bvule |value| (_ bv63 64))) (not (bvule |value| (_ bv16383 64)))) (not (bvule |value| (_ bv1073741823 64)))) (not (=> (bvuge |value| (_ bv1073741824 64)) (= (_ bv8 64) (_ bv8 64)))))))
(check-sat)
(pop)
