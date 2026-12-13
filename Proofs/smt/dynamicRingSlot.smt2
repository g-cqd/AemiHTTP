; id: dynamicRingSlot
; claim: formal contract and trap-freedom proof for HPACKDynamicTable.dynamicRingSlot(position:count:)
; expect: sat unsat unsat unsat unsat
(set-logic QF_BV)
(declare-const |position| (_ BitVec 64))
(declare-const |count| (_ BitVec 64))

; obligation: dynamicRingSlot_non_vacuity (preconditions of `HPACKDynamicTable.dynamicRingSlot(position:count:)` are satisfiable (non-vacuous))
(push)
(assert (and (bvsge |count| (_ bv1 64)) (bvsle |count| (_ bv1000000000 64)) (bvsge |position| (_ bv0 64)) (bvslt |position| |count|)))
(check-sat)
(pop)

; obligation: dynamicRingSlot_trap-freedom_1 (checked `-` does not overflow)
(push)
(assert (and (and (bvsge |count| (_ bv1 64)) (bvsle |count| (_ bv1000000000 64)) (bvsge |position| (_ bv0 64)) (bvslt |position| |count|)) (not (= (bvsub ((_ sign_extend 1) |count|) ((_ sign_extend 1) (_ bv1 64))) ((_ sign_extend 1) ((_ extract 63 0) (bvsub ((_ sign_extend 1) |count|) ((_ sign_extend 1) (_ bv1 64)))))))))
(check-sat)
(pop)

; obligation: dynamicRingSlot_trap-freedom_2 (checked `-` does not overflow)
(push)
(assert (and (and (bvsge |count| (_ bv1 64)) (bvsle |count| (_ bv1000000000 64)) (bvsge |position| (_ bv0 64)) (bvslt |position| |count|)) (not (= (bvsub ((_ sign_extend 1) (bvsub |count| (_ bv1 64))) ((_ sign_extend 1) |position|)) ((_ sign_extend 1) ((_ extract 63 0) (bvsub ((_ sign_extend 1) (bvsub |count| (_ bv1 64))) ((_ sign_extend 1) |position|))))))))
(check-sat)
(pop)

; obligation: dynamicRingSlot_ensures_1 (postcondition `result >= 0` holds on all exit paths)
(push)
(assert (and (and (bvsge |count| (_ bv1 64)) (bvsle |count| (_ bv1000000000 64)) (bvsge |position| (_ bv0 64)) (bvslt |position| |count|)) (not (bvsge (bvsub (bvsub |count| (_ bv1 64)) |position|) (_ bv0 64)))))
(check-sat)
(pop)

; obligation: dynamicRingSlot_ensures_2 (postcondition `result < count` holds on all exit paths)
(push)
(assert (and (and (bvsge |count| (_ bv1 64)) (bvsle |count| (_ bv1000000000 64)) (bvsge |position| (_ bv0 64)) (bvslt |position| |count|)) (not (bvslt (bvsub (bvsub |count| (_ bv1 64)) |position|) |count|))))
(check-sat)
(pop)
