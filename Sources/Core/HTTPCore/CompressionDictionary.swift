/// RFC 9842 (*Compression Dictionary Transport*) header serialization and `dcz` (`Content-Encoding: dcz`)
/// wire framing helpers.
///
/// Pairs with `HTTPZstd.ZstdDictionary` to serve dictionary-compressed HTML/API responses with
/// 50–80% smaller repeat-visit transfers over standalone Brotli/Zstd.
public enum CompressionDictionary {
    /// RFC 9842 §5 `dcz` 8-byte magic header (`0x5e 0x2a 0x4d 0x18 0x20 0x00 0x00 0x00`:
    /// Zstandard skippable frame magic `0x184D2A5E` + 32-byte payload length for SHA-256 dictionary hash).
    public static let dczMagic: [UInt8] = [0x5E, 0x2A, 0x4D, 0x18, 0x20, 0x00, 0x00, 0x00]

    /// Fixed header length of a `dcz` response: 8-byte magic + 32-byte SHA-256 dictionary digest.
    public static let dczHeaderLength = 40

    /// Serializes a spec-exact RFC 9842 §2.1 `Use-As-Dictionary` HTTP Structured Field header value
    /// using ``StructuredFields``.
    ///
    /// Example: `match="/*", match-dest=("document"), id="v1"`
    public static func useAsDictionaryHeader(
        match: String,
        matchDest: [String] = [],
        id: String? = nil,
        type: String? = nil
    ) throws(StructuredFields.SerializeError) -> String {
        var entries: [StructuredFields.DictionaryEntry] = [
            StructuredFields.DictionaryEntry(
                key: "match",
                value: .item(StructuredFields.Item(.string(match)))
            )
        ]
        if !matchDest.isEmpty {
            let items = matchDest.map { StructuredFields.Item(.string($0)) }
            entries.append(
                StructuredFields.DictionaryEntry(
                    key: "match-dest",
                    value: .innerList(StructuredFields.InnerList(items))
                )
            )
        }
        if let id, !id.isEmpty {
            entries.append(
                StructuredFields.DictionaryEntry(
                    key: "id",
                    value: .item(StructuredFields.Item(.string(id)))
                )
            )
        }
        if let type, !type.isEmpty, type != "raw" {
            entries.append(
                StructuredFields.DictionaryEntry(
                    key: "type",
                    value: .item(StructuredFields.Item(.token(type)))
                )
            )
        }
        return try StructuredFields.serialize(dictionary: entries)
    }

    /// Wraps a Zstandard dictionary-compressed payload with the RFC 9842 §5 `dcz` header
    /// (`dczMagic` + 32-byte SHA-256 hash of the raw dictionary bytes).
    ///
    /// Returns `nil` if `dictionarySHA256.count != 32`.
    public static func frameDCZ(
        zstdPayload: [UInt8],
        dictionarySHA256: [UInt8]
    ) -> [UInt8]? {
        guard dictionarySHA256.count == 32 else {
            return nil
        }
        var out: [UInt8] = []
        out.reserveCapacity(dczHeaderLength + zstdPayload.count)
        out.append(contentsOf: dczMagic)
        out.append(contentsOf: dictionarySHA256)
        out.append(contentsOf: zstdPayload)
        return out
    }

    /// Parses an RFC 9842 §5 `dcz` stream into `(dictionarySHA256, zstdPayload)`, or `nil` if malformed.
    public static func parseDCZ(
        _ bytes: [UInt8]
    ) -> (dictionarySHA256: [UInt8], zstdPayload: ArraySlice<UInt8>)? {
        guard bytes.count >= dczHeaderLength else {
            return nil
        }
        for i in 0 ..< dczMagic.count where bytes[i] != dczMagic[i] {
            return nil
        }
        let hash = Array(bytes[dczMagic.count ..< dczHeaderLength])
        let payload = bytes[dczHeaderLength...]
        return (hash, payload)
    }
}
