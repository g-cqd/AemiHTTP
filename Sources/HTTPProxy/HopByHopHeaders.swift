//
//  HopByHopHeaders.swift
//  HTTPProxy
//
//  RFC 9110 §7.6.1 hop-by-hop header stripping. Removes the fixed hop-by-hop set AND every field
//  name listed inside the message's `Connection` header(s) — MUST run *before* the reverse proxy
//  stamps its own `Forwarded` / `X-Forwarded-*` / `Via` headers so a client cannot trick the proxy
//  into stripping headers the proxy itself just added (CVE-2022-31129 / hop-by-hop abuse).
//

internal import HTTPCore

enum HopByHopHeaders {
    /// RFC 9110 §7.6.1 fixed hop-by-hop header names (all lowercase).
    private static let fixed: Set<String> = [
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "trailers",
        "transfer-encoding",
        "upgrade"
    ]

    /// Returns a copy of `fields` with all hop-by-hop headers removed (both the RFC fixed set and
    /// any additional field names nominated in `Connection`).
    static func stripping(from fields: HTTPFields) -> HTTPFields {
        var nominated: Set<String> = []
        for value in fields.values(for: .connection) {
            for part in value.split(separator: ",") {
                let token = trimWhitespace(part).lowercased()
                if !token.isEmpty {
                    nominated.insert(token)
                }
            }
        }
        var cleaned = HTTPFields()
        cleaned.reserveCapacity(fields.count)
        for field in fields {
            let name = field.name.rawName
            if fixed.contains(name) || nominated.contains(name) {
                continue
            }
            cleaned.append(field)
        }
        return cleaned
    }

    private static func trimWhitespace(_ text: Substring) -> Substring {
        var start = text.startIndex
        var end = text.endIndex
        while start < end, text[start] == " " || text[start] == "\t" {
            start = text.index(after: start)
        }
        while end > start {
            let prev = text.index(before: end)
            guard text[prev] == " " || text[prev] == "\t" else {
                break
            }
            end = prev
        }
        return text[start ..< end]
    }
}
