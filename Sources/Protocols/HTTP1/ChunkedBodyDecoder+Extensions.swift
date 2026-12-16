//
//  ChunkedBodyDecoder+Extensions.swift
//  HTTP1
//
//  RFC 9112 §7.1.1 chunk-extension grammar:
//    chunk-ext      = *( BWS ";" BWS chunk-ext-name [ BWS "=" BWS chunk-ext-val ] )
//    chunk-ext-name = token
//    chunk-ext-val  = token / quoted-string
//

internal import AemiKernel
import HTTPCore

extension ChunkedBodyDecoder {
    /// Whether `line[start...]` is a well-formed `chunk-ext` (the empty extension is valid).
    ///
    /// Control octets, an empty extension name, an unterminated quoted-string and trailing whitespace that does not
    /// introduce another extension are all refused — an unchecked extension is a request-smuggling vector.
    static func isValidChunkExtensions(_ line: RawSpan, from start: Int) -> Bool {
        let count = line.byteCount
        var index = start
        while index < count {
            index = skipBWS(line, from: index)
            guard index < count, line.loadU8(index) == 0x3B else {
                return false
            }
            index = skipBWS(line, from: index + 1)
            let nameEnd = skipToken(line, from: index)
            guard nameEnd > index else {
                return false
            }
            index = nameEnd
            let afterBWS = skipBWS(line, from: index)
            guard afterBWS < count, line.loadU8(afterBWS) == 0x3D else {
                continue
            }
            index = skipBWS(line, from: afterBWS + 1)
            if index < count, line.loadU8(index) == 0x22 {
                guard let end = skipQuotedString(line, from: index) else {
                    return false
                }
                index = end
            }
            else {
                let valueEnd = skipToken(line, from: index)
                guard valueEnd > index else {
                    return false
                }
                index = valueEnd
            }
        }
        return true
    }

    private static func skipBWS(_ line: RawSpan, from start: Int) -> Int {
        var index = start
        while index < line.byteCount, line.loadU8(index) == 0x20 || line.loadU8(index) == 0x09 {
            index += 1
        }
        return index
    }

    private static func skipToken(_ line: RawSpan, from start: Int) -> Int {
        var index = start
        while index < line.byteCount, FieldValidation.isTokenByte(line.loadU8(index)) {
            index += 1
        }
        return index
    }

    /// Index after the closing DQUOTE of the quoted-string opening at `start`; `nil` if malformed or unterminated.
    private static func skipQuotedString(_ line: RawSpan, from start: Int) -> Int? {
        var index = start + 1
        while index < line.byteCount {
            let byte = line.loadU8(index)
            if byte == 0x22 {
                return index + 1
            }
            if byte == 0x5C {  // quoted-pair = "\" ( HTAB / SP / VCHAR / obs-text )
                guard index + 1 < line.byteCount, isQuotedPairByte(line.loadU8(index + 1)) else {
                    return nil
                }
                index += 2
                continue
            }
            guard isQDText(byte) else {
                return nil
            }
            index += 1
        }
        return nil
    }

    private static func isQDText(_ byte: UInt8) -> Bool {
        byte == 0x09 || byte == 0x20 || byte == 0x21 || (byte >= 0x23 && byte <= 0x5B)
            || (byte >= 0x5D && byte <= 0x7E)
            || byte >= 0x80
    }

    private static func isQuotedPairByte(_ byte: UInt8) -> Bool {
        byte == 0x09 || (byte >= 0x20 && byte <= 0x7E) || byte >= 0x80
    }
}
