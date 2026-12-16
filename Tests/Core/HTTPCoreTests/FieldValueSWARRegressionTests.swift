//
//  FieldValueSWARRegressionTests.swift
//  HTTPCoreTests
//
//  Regression for the SWAR field-value validator: an HTAB followed by SP inside a value of eight or more octets was
//  refused (borrow across octets in the `has-less` trick). Found by differential fuzzing against al std/http.
//

import Testing

@testable import HTTPCore

@Suite("RFC 9110 §5.5 — field-value SWAR validator is exact at every alignment")
struct FieldValueSWARRegressionTests {
    @Test("HTAB then SP is legal at every offset and length, on the SWAR and the SIMD path")
    func tabSpaceIsAccepted() {
        for length in 2 ... 130 {
            for offset in 0 ... (length - 2) {
                var value = [UInt8](repeating: 0x61, count: length)
                value[offset] = 0x09
                value[offset + 1] = 0x20
                #expect(
                    FieldValidation.isValidFieldValue(value), "length \(length) offset \(offset)")
            }
        }
    }

    @Test(
        "a control, DEL or NUL is still refused at every offset, including right after a legal HTAB"
    )
    func controlsAreStillRefused() {
        for length in 1 ... 130 {
            for offset in 0 ..< length {
                for bad: UInt8 in [0x00, 0x01, 0x0A, 0x0D, 0x1F, 0x7F] {
                    var value = [UInt8](repeating: 0x61, count: length)
                    value[offset] = bad
                    #expect(
                        !FieldValidation.isValidFieldValue(value),
                        "bad \(bad) length \(length) offset \(offset)")
                    if offset > 0 {
                        value[offset - 1] = 0x09
                        #expect(
                            !FieldValidation.isValidFieldValue(value),
                            "after HTAB: bad \(bad) \(length)/\(offset)")
                    }
                }
            }
        }
    }

    @Test(
        "the SWAR predicate agrees with the per-octet definition on every pair of adjacent octets")
    func exhaustiveAdjacentPairs() {
        for first in 0 ... 255 {
            for second in 0 ... 255 {
                let value: [UInt8] = [
                    0x61, UInt8(first), UInt8(second), 0x62, 0x63, 0x64, 0x65, 0x66, 0x67
                ]
                let expected = value.allSatisfy { FieldValidation.isFieldValueByte($0) }
                #expect(FieldValidation.isValidFieldValue(value) == expected, "\(first),\(second)")
            }
        }
    }
}
