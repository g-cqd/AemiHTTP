; id: grantReservation
; claim: formal contract and trap-freedom proof for HTTP2FlowControlWindow.grantReservation(requested:available:)
; expect: sat unsat unsat unsat unsat
(set-logic QF_BV)
(declare-const |requested| (_ BitVec 64))
(declare-const |available| (_ BitVec 64))

; obligation: grantReservation_non_vacuity (preconditions of `HTTP2FlowControlWindow.grantReservation(requested:available:)` are satisfiable (non-vacuous))
(push)
(assert (bvsge |available| (_ bv0 64)))
(check-sat)
(pop)

; obligation: grantReservation_ensures_1 (postcondition `result >= 0` holds on all exit paths)
(push)
(assert (or (and (and (bvsge |available| (_ bv0 64)) (bvsle |requested| (_ bv0 64))) (not (bvsge (_ bv0 64) (_ bv0 64)))) (and (and (bvsge |available| (_ bv0 64)) (not (bvsle |requested| (_ bv0 64)))) (not (bvsge (ite (bvslt |requested| |available|) |requested| |available|) (_ bv0 64))))))
(check-sat)
(pop)

; obligation: grantReservation_ensures_2 (postcondition `result <= available` holds on all exit paths)
(push)
(assert (or (and (and (bvsge |available| (_ bv0 64)) (bvsle |requested| (_ bv0 64))) (not (bvsle (_ bv0 64) |available|))) (and (and (bvsge |available| (_ bv0 64)) (not (bvsle |requested| (_ bv0 64)))) (not (bvsle (ite (bvslt |requested| |available|) |requested| |available|) |available|)))))
(check-sat)
(pop)

; obligation: grantReservation_ensures_3 (postcondition `implies(requested <= 0, result == 0)` holds on all exit paths)
(push)
(assert (or (and (and (bvsge |available| (_ bv0 64)) (bvsle |requested| (_ bv0 64))) (not (=> (bvsle |requested| (_ bv0 64)) (= (_ bv0 64) (_ bv0 64))))) (and (and (bvsge |available| (_ bv0 64)) (not (bvsle |requested| (_ bv0 64)))) (not (=> (bvsle |requested| (_ bv0 64)) (= (ite (bvslt |requested| |available|) |requested| |available|) (_ bv0 64)))))))
(check-sat)
(pop)

; obligation: grantReservation_ensures_4 (postcondition `implies(requested > 0, result <= requested)` holds on all exit paths)
(push)
(assert (or (and (and (bvsge |available| (_ bv0 64)) (bvsle |requested| (_ bv0 64))) (not (=> (bvsgt |requested| (_ bv0 64)) (bvsle (_ bv0 64) |requested|)))) (and (and (bvsge |available| (_ bv0 64)) (not (bvsle |requested| (_ bv0 64)))) (not (=> (bvsgt |requested| (_ bv0 64)) (bvsle (ite (bvslt |requested| |available|) |requested| |available|) |requested|))))))
(check-sat)
(pop)
