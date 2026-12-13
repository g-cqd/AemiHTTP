; id: relativeIndex
; claim: formal contract and trap-freedom proof for HPACKDynamicTable.relativeIndex(insertCount:sequence:)
; expect: sat unsat unsat unsat unsat unsat
(set-logic QF_BV)
(declare-const |insertCount| (_ BitVec 64))
(declare-const |sequence| (_ BitVec 64))

; obligation: relativeIndex_non_vacuity (preconditions of `HPACKDynamicTable.relativeIndex(insertCount:sequence:)` are satisfiable (non-vacuous))
(push)
(assert (and (bvsge |insertCount| (_ bv1 64)) (bvsle |insertCount| (_ bv1000000000 64)) (bvsge |sequence| (_ bv0 64)) (bvslt |sequence| |insertCount|)))
(check-sat)
(pop)

; obligation: relativeIndex_trap-freedom_1 (checked `+` does not overflow)
(push)
(assert (and (and (bvsge |insertCount| (_ bv1 64)) (bvsle |insertCount| (_ bv1000000000 64)) (bvsge |sequence| (_ bv0 64)) (bvslt |sequence| |insertCount|)) (not (= (bvadd ((_ sign_extend 1) (_ bv61 64)) ((_ sign_extend 1) (_ bv1 64))) ((_ sign_extend 1) ((_ extract 63 0) (bvadd ((_ sign_extend 1) (_ bv61 64)) ((_ sign_extend 1) (_ bv1 64)))))))))
(check-sat)
(pop)

; obligation: relativeIndex_trap-freedom_2 (checked `-` does not overflow)
(push)
(assert (and (and (bvsge |insertCount| (_ bv1 64)) (bvsle |insertCount| (_ bv1000000000 64)) (bvsge |sequence| (_ bv0 64)) (bvslt |sequence| |insertCount|)) (not (= (bvsub ((_ sign_extend 1) |insertCount|) ((_ sign_extend 1) (_ bv1 64))) ((_ sign_extend 1) ((_ extract 63 0) (bvsub ((_ sign_extend 1) |insertCount|) ((_ sign_extend 1) (_ bv1 64)))))))))
(check-sat)
(pop)

; obligation: relativeIndex_trap-freedom_3 (checked `-` does not overflow)
(push)
(assert (and (and (bvsge |insertCount| (_ bv1 64)) (bvsle |insertCount| (_ bv1000000000 64)) (bvsge |sequence| (_ bv0 64)) (bvslt |sequence| |insertCount|)) (not (= (bvsub ((_ sign_extend 1) (bvsub |insertCount| (_ bv1 64))) ((_ sign_extend 1) |sequence|)) ((_ sign_extend 1) ((_ extract 63 0) (bvsub ((_ sign_extend 1) (bvsub |insertCount| (_ bv1 64))) ((_ sign_extend 1) |sequence|))))))))
(check-sat)
(pop)

; obligation: relativeIndex_trap-freedom_4 (checked `+` does not overflow)
(push)
(assert (and (and (bvsge |insertCount| (_ bv1 64)) (bvsle |insertCount| (_ bv1000000000 64)) (bvsge |sequence| (_ bv0 64)) (bvslt |sequence| |insertCount|)) (not (= (bvadd ((_ sign_extend 1) (bvadd (_ bv61 64) (_ bv1 64))) ((_ sign_extend 1) (bvsub (bvsub |insertCount| (_ bv1 64)) |sequence|))) ((_ sign_extend 1) ((_ extract 63 0) (bvadd ((_ sign_extend 1) (bvadd (_ bv61 64) (_ bv1 64))) ((_ sign_extend 1) (bvsub (bvsub |insertCount| (_ bv1 64)) |sequence|)))))))))
(check-sat)
(pop)

; obligation: relativeIndex_ensures_1 (postcondition `result >= 62` holds on all exit paths)
(push)
(assert (and (and (bvsge |insertCount| (_ bv1 64)) (bvsle |insertCount| (_ bv1000000000 64)) (bvsge |sequence| (_ bv0 64)) (bvslt |sequence| |insertCount|)) (not (bvsge (bvadd (bvadd (_ bv61 64) (_ bv1 64)) (bvsub (bvsub |insertCount| (_ bv1 64)) |sequence|)) (_ bv62 64)))))
(check-sat)
(pop)
