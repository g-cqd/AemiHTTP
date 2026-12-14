; id: multiplexedDriverDisposition
; claim: formal contract and trap-freedom proof for multiplexedDriverDisposition(canOpen:hasActive:)
; expect: unsat unsat unsat unsat unsat
(set-logic QF_BV)
(declare-const |canOpen| Bool)
(declare-const |hasActive| Bool)

; obligation: multiplexedDriverDisposition_ensures_1 (postcondition `result >= 0` holds on all exit paths)
(push)
(assert (or (and |canOpen| (not (bvsge (_ bv2 64) (_ bv0 64)))) (and (and (not |canOpen|) |hasActive|) (not (bvsge (_ bv1 64) (_ bv0 64)))) (and (and (not |canOpen|) (not |hasActive|)) (not (bvsge (_ bv0 64) (_ bv0 64))))))
(check-sat)
(pop)

; obligation: multiplexedDriverDisposition_ensures_2 (postcondition `result <= 2` holds on all exit paths)
(push)
(assert (or (and |canOpen| (not (bvsle (_ bv2 64) (_ bv2 64)))) (and (and (not |canOpen|) |hasActive|) (not (bvsle (_ bv1 64) (_ bv2 64)))) (and (and (not |canOpen|) (not |hasActive|)) (not (bvsle (_ bv0 64) (_ bv2 64))))))
(check-sat)
(pop)

; obligation: multiplexedDriverDisposition_ensures_3 (postcondition `implies(canOpen, result == 2)` holds on all exit paths)
(push)
(assert (or (and |canOpen| (not (=> |canOpen| (= (_ bv2 64) (_ bv2 64))))) (and (and (not |canOpen|) |hasActive|) (not (=> |canOpen| (= (_ bv1 64) (_ bv2 64))))) (and (and (not |canOpen|) (not |hasActive|)) (not (=> |canOpen| (= (_ bv0 64) (_ bv2 64)))))))
(check-sat)
(pop)

; obligation: multiplexedDriverDisposition_ensures_4 (postcondition `implies(!canOpen && hasActive, result == 1)` holds on all exit paths)
(push)
(assert (or (and |canOpen| (not (=> (and (not |canOpen|) |hasActive|) (= (_ bv2 64) (_ bv1 64))))) (and (and (not |canOpen|) |hasActive|) (not (=> (and (not |canOpen|) |hasActive|) (= (_ bv1 64) (_ bv1 64))))) (and (and (not |canOpen|) (not |hasActive|)) (not (=> (and (not |canOpen|) |hasActive|) (= (_ bv0 64) (_ bv1 64)))))))
(check-sat)
(pop)

; obligation: multiplexedDriverDisposition_ensures_5 (postcondition `implies(!canOpen && !hasActive, result == 0)` holds on all exit paths)
(push)
(assert (or (and |canOpen| (not (=> (and (not |canOpen|) (not |hasActive|)) (= (_ bv2 64) (_ bv0 64))))) (and (and (not |canOpen|) |hasActive|) (not (=> (and (not |canOpen|) (not |hasActive|)) (= (_ bv1 64) (_ bv0 64))))) (and (and (not |canOpen|) (not |hasActive|)) (not (=> (and (not |canOpen|) (not |hasActive|)) (= (_ bv0 64) (_ bv0 64)))))))
(check-sat)
(pop)
