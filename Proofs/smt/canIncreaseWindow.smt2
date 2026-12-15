; id: canIncreaseWindow
; claim: formal contract and trap-freedom proof for HTTP2FlowControlWindow.canIncreaseWindow(size:delta:)
; expect: sat unsat unsat
(set-logic QF_BV)
(declare-const |size| (_ BitVec 64))
(declare-const |delta| (_ BitVec 64))

; obligation: canIncreaseWindow_non_vacuity (preconditions of `HTTP2FlowControlWindow.canIncreaseWindow(size:delta:)` are satisfiable (non-vacuous))
(push)
(assert (and (bvsge |size| (bvsub (_ bv0 64) (_ bv2147483648 64))) (bvsle |size| (_ bv2147483647 64)) (bvsge |delta| (bvsub (_ bv0 64) (_ bv2147483648 64))) (bvsle |delta| (_ bv2147483647 64))))
(check-sat)
(pop)

; obligation: canIncreaseWindow_trap-freedom_1 (checked `-` does not overflow)
(push)
(assert (and (and (bvsge |size| (bvsub (_ bv0 64) (_ bv2147483648 64))) (bvsle |size| (_ bv2147483647 64)) (bvsge |delta| (bvsub (_ bv0 64) (_ bv2147483648 64))) (bvsle |delta| (_ bv2147483647 64))) (not (= (bvsub ((_ sign_extend 1) (_ bv2147483647 64)) ((_ sign_extend 1) |size|)) ((_ sign_extend 1) ((_ extract 63 0) (bvsub ((_ sign_extend 1) (_ bv2147483647 64)) ((_ sign_extend 1) |size|))))))))
(check-sat)
(pop)

; obligation: canIncreaseWindow_ensures_1 (postcondition `implies(result, size + delta <= 2_147_483_647)` holds on all exit paths)
(push)
(assert (and (and (bvsge |size| (bvsub (_ bv0 64) (_ bv2147483648 64))) (bvsle |size| (_ bv2147483647 64)) (bvsge |delta| (bvsub (_ bv0 64) (_ bv2147483648 64))) (bvsle |delta| (_ bv2147483647 64))) (not (=> (bvsle |delta| (bvsub (_ bv2147483647 64) |size|)) (bvsle (bvadd |size| |delta|) (_ bv2147483647 64))))))
(check-sat)
(pop)
