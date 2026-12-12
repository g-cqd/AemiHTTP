; id: isWithinTLSRecordLimit
; claim: formal contract and trap-freedom proof for TLSRecordProtector.isWithinTLSRecordLimit(sequence:limit:)
; expect: sat unsat unsat
(set-logic QF_BV)
(declare-const |sequence| (_ BitVec 64))
(declare-const |limit| (_ BitVec 64))

; obligation: isWithinTLSRecordLimit_non_vacuity (preconditions of `TLSRecordProtector.isWithinTLSRecordLimit(sequence:limit:)` are satisfiable (non-vacuous))
(push)
(assert (and (bvsge |sequence| (_ bv0 64)) (bvsge |limit| (_ bv0 64))))
(check-sat)
(pop)

; obligation: isWithinTLSRecordLimit_ensures_1 (postcondition `implies(result, sequence < limit)` holds on all exit paths)
(push)
(assert (and (and (bvsge |sequence| (_ bv0 64)) (bvsge |limit| (_ bv0 64))) (not (=> (bvslt |sequence| |limit|) (bvslt |sequence| |limit|)))))
(check-sat)
(pop)

; obligation: isWithinTLSRecordLimit_ensures_2 (postcondition `implies(sequence >= limit, !result)` holds on all exit paths)
(push)
(assert (and (and (bvsge |sequence| (_ bv0 64)) (bvsge |limit| (_ bv0 64))) (not (=> (bvsge |sequence| |limit|) (not (bvslt |sequence| |limit|))))))
(check-sat)
(pop)
