//
//  CConstants.swift
//  HTTPCore
//
//  Reads a libc constant as a fixed-width integer whether the platform's Swift overlay imported it as an enum or as a
//  plain integer. glibc imports `SOCK_STREAM`, `EPOLLIN` and similar as enums (read through `.rawValue`); musl, the
//  libc of the Swift static Linux SDK, imports them as integers. The two overloads never both apply, so a call site
//  needs no `#if`.
//

@inline(__always)
package func cInt32(_ value: some BinaryInteger) -> Int32 {
    Int32(truncatingIfNeeded: value)
}

@inline(__always)
package func cInt32<Constant: RawRepresentable>(_ value: Constant) -> Int32
where Constant.RawValue: BinaryInteger {
    Int32(truncatingIfNeeded: value.rawValue)
}

@inline(__always)
package func cUInt32(_ value: some BinaryInteger) -> UInt32 {
    UInt32(truncatingIfNeeded: value)
}

@inline(__always)
package func cUInt32<Constant: RawRepresentable>(_ value: Constant) -> UInt32
where Constant.RawValue: BinaryInteger {
    UInt32(truncatingIfNeeded: value.rawValue)
}
