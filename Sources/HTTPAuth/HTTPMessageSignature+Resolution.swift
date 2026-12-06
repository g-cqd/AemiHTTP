// swiftlint:disable sorted_imports - swift-format sorts underscore-prefixed modules last
internal import Crypto
internal import HTTPCore
internal import _CryptoExtras

// swiftlint:enable sorted_imports

extension HTTPMessageSignature {
    // MARK: - Component Resolution (RFC 9421 §2.1 & §2.2)

    static func resolveComponent(
        name: String,
        parameters: StructuredFields.Parameters,
        in message: Message
    ) throws(Error) -> String {
        let isReqRef = parameters["req"] == .boolean(true)
        let targetMessage: Message
        if isReqRef {
            guard case .response(_, let req?) = message else {
                throw .missingComponent(name)
            }
            targetMessage = .request(req)
        }
        else {
            targetMessage = message
        }

        if name.hasPrefix("@") {
            return try resolveDerived(name: name, parameters: parameters, in: targetMessage)
        }

        // HTTP Field Component (§2.1)
        let fields: HTTPFields
        switch targetMessage {
            case .request(let req):
                fields = req.headerFields
            case .response(let res, _):
                fields = res.headerFields
        }
        guard let fieldName = HTTPFieldName(name) else {
            throw .missingComponent(name)
        }
        let values = fields.values(for: fieldName)
        guard !values.isEmpty else {
            throw .missingComponent(name)
        }

        // Binary-wrapped field value (`;bs`, RFC 9421 §2.1.3)
        if parameters["bs"] == .boolean(true) {
            let wrapped = values.map { raw in
                let trimmed = trimOWS(raw)
                return ":\(Base64.encode(Array(trimmed.utf8), alphabet: .standard, padded: true)):"
            }
            return wrapped.joined(separator: ", ")
        }

        // Strict canonical field combination (§2.1): trim OWS per line and join with ", "
        let combined = values.map(trimOWS).joined(separator: ", ")

        // Structured-field canonicalization (`;sf`, RFC 9421 §2.1.1)
        if parameters["sf"] == .boolean(true) {
            if let dict = try? StructuredFields.parseDictionary(combined),
                let canonical = try? StructuredFields.serialize(dictionary: dict)
            {
                return canonical
            }
            if let item = try? StructuredFields.parseItem(combined),
                let canonical = try? StructuredFields.serialize(item)
            {
                return canonical
            }
            if let list = try? StructuredFields.parseList(combined),
                let canonical = try? StructuredFields.serialize(list: list)
            {
                return canonical
            }
            throw .missingComponent(name)
        }

        return combined
    }

    // swiftlint:disable:next cyclomatic_complexity
    private static func resolveDerived(
        name: String,
        parameters: StructuredFields.Parameters,
        in message: Message
    ) throws(Error) -> String {
        switch (name, message) {
            case ("@status", .response(let res, _)):
                return res.status.decimalString
            case ("@method", .request(let req)):
                return req.method.rawValue
            case ("@scheme", .request(let req)):
                guard let scheme = req.scheme?.lowercased(), !scheme.isEmpty else {
                    throw .missingComponent(name)
                }
                return scheme
            case ("@authority", .request(let req)):
                let raw = req.authority ?? req.headerFields[.host]
                guard let raw, !raw.isEmpty else { throw .missingComponent(name) }
                return raw.lowercased()
            case ("@request-target", .request(let req)):
                return req.path
            case ("@path", .request(let req)):
                if let q = req.path.firstIndex(of: "?") {
                    let prefix = req.path[..<q]
                    return prefix.isEmpty ? "/" : String(prefix)
                }
                return req.path.isEmpty ? "/" : req.path
            case ("@query", .request(let req)):
                if let q = req.path.firstIndex(of: "?") {
                    return String(req.path[q...])
                }
                return "?"
            case ("@query-param", .request(let req)):
                guard case .string(let paramName) = parameters["name"] else {
                    throw .missingComponent(name)
                }
                guard let q = req.path.firstIndex(of: "?") else {
                    throw .missingComponent(name)
                }
                let queryString = req.path[req.path.index(after: q)...]
                for pair in queryString.split(separator: "&", omittingEmptySubsequences: false) {
                    let parts = pair.split(
                        separator: "=", maxSplits: 1, omittingEmptySubsequences: false
                    )
                    let key = String(parts[0])
                    if key == paramName {
                        return parts.count > 1 ? String(parts[1]) : ""
                    }
                }
                throw .missingComponent(name)
            case ("@target-uri", .request(let req)):
                let scheme = (req.scheme ?? "https").lowercased()
                let authority = (req.authority ?? req.headerFields[.host] ?? "").lowercased()
                guard !authority.isEmpty else { throw .missingComponent(name) }
                return "\(scheme)://\(authority)\(req.path)"
            default:
                throw .missingComponent(name)
        }
    }

    private static func trimOWS(_ s: String) -> String {
        var bytes = Array(s.utf8)
        while let first = bytes.first, first == 0x20 || first == 0x09 { bytes.removeFirst() }
        while let last = bytes.last, last == 0x20 || last == 0x09 { bytes.removeLast() }
        return String(decoding: bytes, as: Unicode.UTF8.self)
    }

    // MARK: - Cryptographic Primitives (RFC 9421 §3.3)

    static func computeSignature(base: [UInt8], key: SigningKey) throws(Error) -> [UInt8] {
        switch key {
            case .ed25519(let priv):
                guard let sig = try? priv.signature(for: base) else { throw .signingFailed }
                return Array(sig)
            case .ecdsaP256SHA256(let priv):
                guard let sig = try? priv.signature(for: base) else { throw .signingFailed }
                return Array(sig.rawRepresentation)
            case .ecdsaP384SHA384(let priv):
                guard let sig = try? priv.signature(for: base) else { throw .signingFailed }
                return Array(sig.rawRepresentation)
            case .rsaPSSSHA512(let priv):
                guard
                    let sig = try? priv.signature(
                        for: SHA512.hash(data: base),
                        padding: .PSS
                    )
                else {
                    throw .signingFailed
                }
                return Array(sig.rawRepresentation)
            case .hmacSHA256(let sym):
                return Array(HMAC<SHA256>.authenticationCode(for: base, using: sym))
        }
    }

    static func verifyCryptographic(
        signature: [UInt8],
        over base: [UInt8],
        key: VerifyingKey
    ) -> Bool {
        switch key {
            case .ed25519(let pub):
                return pub.isValidSignature(signature, for: base)
            case .ecdsaP256SHA256(let pub):
                guard let sig = try? P256.Signing.ECDSASignature(rawRepresentation: signature)
                else { return false }
                return pub.isValidSignature(sig, for: base)
            case .ecdsaP384SHA384(let pub):
                guard let sig = try? P384.Signing.ECDSASignature(rawRepresentation: signature)
                else { return false }
                return pub.isValidSignature(sig, for: base)
            case .rsaPSSSHA512(let pub):
                let sig = _RSA.Signing.RSASignature(rawRepresentation: signature)
                return pub.isValidSignature(
                    sig, for: SHA512.hash(data: base), padding: .PSS
                )
            case .hmacSHA256(let sym):
                let expected = Array(HMAC<SHA256>.authenticationCode(for: base, using: sym))
                return ContentDigest.constantTimeEqual(expected, signature)
        }
    }
}
