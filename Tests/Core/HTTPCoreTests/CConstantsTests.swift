//
//  CConstantsTests.swift
//  HTTPCoreTests
//
//  The libc-constant helpers read the same value whether a platform's Swift overlay imports a constant as an enum
//  (glibc: `.rawValue`) or as a plain integer (musl, the Swift static Linux SDK). The enum overload is exercised with
//  a stand-in.
//

import Testing

@testable import HTTPCore

@Suite("libc constants read as fixed-width integers on every libc")
struct CConstantsTests {
    private enum GlibcStyleSocketType: Int32 {
        case stream = 1
        case datagram = 2
    }

    private enum GlibcStyleEpollEvents: UInt32 {
        case input = 0x001
        case hangup = 0x010
        case oneShot = 0x4000_0000
    }

    @Test
    func anEnumImportedConstantReadsThroughItsRawValue() {
        #expect(cInt32(GlibcStyleSocketType.stream) == 1)
        #expect(cInt32(GlibcStyleSocketType.datagram) == 2)
        #expect(cUInt32(GlibcStyleEpollEvents.input) == 0x001)
        #expect(cUInt32(GlibcStyleEpollEvents.oneShot) == 0x4000_0000)
    }

    @Test
    func anIntegerImportedConstantReadsAsItself() {
        #expect(cInt32(Int32(1)) == 1)
        #expect(cInt32(Int(2)) == 2)
        #expect(cUInt32(UInt32(0x010)) == 0x010)
        #expect(cUInt32(Int32(0x001)) == 0x001)
    }

    @Test
    func aValueWiderThanTheResultKeepsItsLowBitsLikeCDoes() {
        // EPOLLET is bit 31: as a signed `Int32` constant it is negative; the helper must yield the bit pattern.
        #expect(cUInt32(Int32.min) == 0x8000_0000)
        #expect(cInt32(UInt32(0x8000_0000)) == Int32.min)
    }

    @Test
    func theEnumAndIntegerOverloadsAgreeOnTheSameConstant() {
        let asEnum = cUInt32(GlibcStyleEpollEvents.hangup)
        let asInteger = cUInt32(UInt32(0x010))
        #expect(asEnum == asInteger)
    }
}
