; id: varintPrefixLength
; claim: formal contract and trap-freedom proof for QUICVarint.varintPrefixLength(_:)
; expect: unsat unsat
(set-logic QF_BV)
(declare-const |firstByte| (_ BitVec 8))

; obligation: varintPrefixLength_trap-freedom_1 (shift amount is within 0..<8)
(push)
(assert (and true (not (bvult (_ bv6 8) (_ bv8 8)))))
(check-sat)
(pop)

; obligation: varintPrefixLength_ensures_1 (postcondition `result == 1 || result == 2 || result == 4 || result == 8` holds on all exit paths)
(push)
(assert (or (and (= (bvlshr |firstByte| (_ bv6 8)) (_ bv0 8)) (not (or (or (or (= (_ bv1 64) (_ bv1 64)) (= (_ bv1 64) (_ bv2 64))) (= (_ bv1 64) (_ bv4 64))) (= (_ bv1 64) (_ bv8 64))))) (and (and (not (= (bvlshr |firstByte| (_ bv6 8)) (_ bv0 8))) (= (bvlshr |firstByte| (_ bv6 8)) (_ bv1 8))) (not (or (or (or (= (_ bv2 64) (_ bv1 64)) (= (_ bv2 64) (_ bv2 64))) (= (_ bv2 64) (_ bv4 64))) (= (_ bv2 64) (_ bv8 64))))) (and (and (and (not (= (bvlshr |firstByte| (_ bv6 8)) (_ bv0 8))) (not (= (bvlshr |firstByte| (_ bv6 8)) (_ bv1 8)))) (= (bvlshr |firstByte| (_ bv6 8)) (_ bv2 8))) (not (or (or (or (= (_ bv4 64) (_ bv1 64)) (= (_ bv4 64) (_ bv2 64))) (= (_ bv4 64) (_ bv4 64))) (= (_ bv4 64) (_ bv8 64))))) (and (and (and (not (= (bvlshr |firstByte| (_ bv6 8)) (_ bv0 8))) (not (= (bvlshr |firstByte| (_ bv6 8)) (_ bv1 8)))) (not (= (bvlshr |firstByte| (_ bv6 8)) (_ bv2 8)))) (not (or (or (or (= (_ bv8 64) (_ bv1 64)) (= (_ bv8 64) (_ bv2 64))) (= (_ bv8 64) (_ bv4 64))) (= (_ bv8 64) (_ bv8 64)))))))
(check-sat)
(pop)
