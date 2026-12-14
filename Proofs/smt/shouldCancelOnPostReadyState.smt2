; id: shouldCancelOnPostReadyState
; claim: formal contract and trap-freedom proof for NetworkFrameworkConnection.shouldCancelOnPostReadyState(isFailed:)
; expect: unsat unsat
(set-logic QF_BV)
(declare-const |isFailed| Bool)

; obligation: shouldCancelOnPostReadyState_ensures_1 (postcondition `implies(isFailed, result)` holds on all exit paths)
(push)
(assert (and true (not (=> |isFailed| |isFailed|))))
(check-sat)
(pop)

; obligation: shouldCancelOnPostReadyState_ensures_2 (postcondition `implies(!isFailed, !result)` holds on all exit paths)
(push)
(assert (and true (not (=> (not |isFailed|) (not |isFailed|)))))
(check-sat)
(pop)
