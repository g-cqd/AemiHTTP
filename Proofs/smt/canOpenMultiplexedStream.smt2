; id: canOpenMultiplexedStream
; claim: formal contract and trap-freedom proof for canOpenMultiplexedStream(isClosed:engineCanOpen:)
; expect: unsat unsat unsat
(set-logic QF_BV)
(declare-const |isClosed| Bool)
(declare-const |engineCanOpen| Bool)

; obligation: canOpenMultiplexedStream_ensures_1 (postcondition `implies(isClosed, !result)` holds on all exit paths)
(push)
(assert (and true (not (=> |isClosed| (not (and (not |isClosed|) |engineCanOpen|))))))
(check-sat)
(pop)

; obligation: canOpenMultiplexedStream_ensures_2 (postcondition `implies(!engineCanOpen, !result)` holds on all exit paths)
(push)
(assert (and true (not (=> (not |engineCanOpen|) (not (and (not |isClosed|) |engineCanOpen|))))))
(check-sat)
(pop)

; obligation: canOpenMultiplexedStream_ensures_3 (postcondition `implies(!isClosed && engineCanOpen, result)` holds on all exit paths)
(push)
(assert (and true (not (=> (and (not |isClosed|) |engineCanOpen|) (and (not |isClosed|) |engineCanOpen|)))))
(check-sat)
(pop)
