; id: availableBytes
; claim: formal contract and trap-freedom proof for HTTP2FlowControlWindow.availableBytes(size:)
; expect: unsat unsat unsat
(set-logic QF_BV)
(declare-const |size| (_ BitVec 64))

; obligation: availableBytes_ensures_1 (postcondition `result >= 0` holds on all exit paths)
(push)
(assert (and true (not (bvsge (ite (bvsgt |size| (_ bv0 64)) |size| (_ bv0 64)) (_ bv0 64)))))
(check-sat)
(pop)

; obligation: availableBytes_ensures_2 (postcondition `implies(size <= 0, result == 0)` holds on all exit paths)
(push)
(assert (and true (not (=> (bvsle |size| (_ bv0 64)) (= (ite (bvsgt |size| (_ bv0 64)) |size| (_ bv0 64)) (_ bv0 64))))))
(check-sat)
(pop)

; obligation: availableBytes_ensures_3 (postcondition `implies(size > 0, result == size)` holds on all exit paths)
(push)
(assert (and true (not (=> (bvsgt |size| (_ bv0 64)) (= (ite (bvsgt |size| (_ bv0 64)) |size| (_ bv0 64)) |size|)))))
(check-sat)
(pop)
