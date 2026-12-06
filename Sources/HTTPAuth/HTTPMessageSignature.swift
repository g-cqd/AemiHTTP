//
//  HTTPMessageSignature.swift
//  HTTPAuth
//
//  RFC 9421 HTTP Message Signatures (`Signature` + `Signature-Input`).
//  Implements deterministic §2.5 signature-base construction, §2.1 HTTP field & §2.2 derived
//  component resolution (for requests and responses), §3.3 cryptographic algorithms
//  (`ed25519`, `ecdsa-p256-sha256`, `ecdsa-p384-sha384`, `rsa-pss-sha512`, `hmac-sha256`),
//  and fail-closed signature verification with algorithm pinning, timestamp window enforcement,
//  and duplicate-component rejection.
//

// swiftlint:disable sorted_imports - swift-format's OrderedImports sorts `_`-prefixed modules last
public import Crypto
internal import Foundation
public import HTTPCore
public import _CryptoExtras

// swiftlint:enable sorted_imports

/// Signs and verifies HTTP messages per RFC 9421 (`Signature` and `Signature-Input` headers).
public enum HTTPMessageSignature {
    /// Registered HTTP Signature Algorithms supported by this engine (RFC 9421 §3.3).
    public enum Algorithm: String, Sendable, Equatable, Hashable {
        /// EdDSA using Curve25519 (`ed25519`, RFC 9421 §3.3.6).
        case ed25519 = "ed25519"
        /// ECDSA using P-256 and SHA-256 (`ecdsa-p256-sha256`, RFC 9421 §3.3.3).
        case ecdsaP256SHA256 = "ecdsa-p256-sha256"
        /// ECDSA using P-384 and SHA-384 (`ecdsa-p384-sha384`, RFC 9421 §3.3.4).
        case ecdsaP384SHA384 = "ecdsa-p384-sha384"
        /// RSASSA-PSS using SHA-512 (`rsa-pss-sha512`, RFC 9421 §3.3.1).
        case rsaPSSSHA512 = "rsa-pss-sha512"
        /// HMAC using SHA-256 (`hmac-sha256`, RFC 9421 §3.3.5).
        case hmacSHA256 = "hmac-sha256"
    }

    /// A signing key bound to one RFC 9421 algorithm.
    ///
    /// `@unchecked Sendable`: wraps immutable cryptographic key material (same rationale as
    /// ``JWT/Key`` where `swift-crypto` key types are not uniformly marked `Sendable` on Linux).
    public enum SigningKey: @unchecked Sendable {
        /// Ed25519 private key (`ed25519`).
        case ed25519(Curve25519.Signing.PrivateKey)
        /// P-256 ECDSA private key (`ecdsa-p256-sha256`).
        case ecdsaP256SHA256(P256.Signing.PrivateKey)
        /// P-384 ECDSA private key (`ecdsa-p384-sha384`).
        case ecdsaP384SHA384(P384.Signing.PrivateKey)
        /// RSA-PSS-SHA512 private key (`rsa-pss-sha512`).
        case rsaPSSSHA512(_RSA.Signing.PrivateKey)
        /// HMAC-SHA256 shared secret (`hmac-sha256`).
        case hmacSHA256(SymmetricKey)

        /// The RFC 9421 algorithm identifier bound to this key.
        public var algorithm: Algorithm {
            switch self {
                case .ed25519: .ed25519
                case .ecdsaP256SHA256: .ecdsaP256SHA256
                case .ecdsaP384SHA384: .ecdsaP384SHA384
                case .rsaPSSSHA512: .rsaPSSSHA512
                case .hmacSHA256: .hmacSHA256
            }
        }
    }

    /// A verification key bound to one RFC 9421 algorithm (prevents algorithm-confusion attacks).
    public enum VerifyingKey: @unchecked Sendable {
        /// Ed25519 public key (`ed25519`).
        case ed25519(Curve25519.Signing.PublicKey)
        /// P-256 ECDSA public key (`ecdsa-p256-sha256`).
        case ecdsaP256SHA256(P256.Signing.PublicKey)
        /// P-384 ECDSA public key (`ecdsa-p384-sha384`).
        case ecdsaP384SHA384(P384.Signing.PublicKey)
        /// RSA-PSS-SHA512 public key (`rsa-pss-sha512`).
        case rsaPSSSHA512(_RSA.Signing.PublicKey)
        /// HMAC-SHA256 shared secret (`hmac-sha256`).
        case hmacSHA256(SymmetricKey)

        /// The RFC 9421 algorithm identifier bound to this key.
        public var algorithm: Algorithm {
            switch self {
                case .ed25519: .ed25519
                case .ecdsaP256SHA256: .ecdsaP256SHA256
                case .ecdsaP384SHA384: .ecdsaP384SHA384
                case .rsaPSSSHA512: .rsaPSSSHA512
                case .hmacSHA256: .hmacSHA256
            }
        }
    }

    /// One covered component identifier inside a signature's `Signature-Input` inner list (RFC 9421 §2).
    public struct Component: Sendable, Equatable {
        /// Component name: a lowercase HTTP field name or a `@`-prefixed derived component
        /// (for example, `"@method"`, `"@authority"`, `"@path"`, `"content-digest"`).
        public let name: String
        /// Optional RFC 9421 component parameters (for example, `sf`, `bs`, `req`, `name="foo"`).
        public let parameters: StructuredFields.Parameters

        /// Creates a covered component identifier.
        public init(_ name: String, parameters: StructuredFields.Parameters = .init()) {
            self.name = name
            self.parameters = parameters
        }

        /// `@method` derived component (RFC 9421 §2.2.1).
        public static let method = Self("@method")
        /// `@target-uri` derived component (RFC 9421 §2.2.2).
        public static let targetURI = Self("@target-uri")
        /// `@authority` derived component (RFC 9421 §2.2.3).
        public static let authority = Self("@authority")
        /// `@scheme` derived component (RFC 9421 §2.2.4).
        public static let scheme = Self("@scheme")
        /// `@request-target` derived component (RFC 9421 §2.2.5).
        public static let requestTarget = Self("@request-target")
        /// `@path` derived component (RFC 9421 §2.2.6).
        public static let path = Self("@path")
        /// `@query` derived component (RFC 9421 §2.2.7).
        public static let query = Self("@query")
        /// `@status` derived component (RFC 9421 §2.2.9, responses only).
        public static let status = Self("@status")

        /// `@query-param;name="<name>"` derived component (RFC 9421 §2.2.8).
        public static func queryParam(_ name: String) -> Self {
            var params = StructuredFields.Parameters()
            params.set("name", to: .string(name))
            return Self("@query-param", parameters: params)
        }

        /// An HTTP field component by canonical name.
        public static func field(_ name: HTTPFieldName, sf: Bool = false, bs: Bool = false) -> Self
        {
            var params = StructuredFields.Parameters()
            if sf { params.set("sf", to: .boolean(true)) }
            if bs { params.set("bs", to: .boolean(true)) }
            return Self(name.canonicalName, parameters: params)
        }

        /// Converts this component to its RFC 9651 Structured Field Item representation.
        func asStructuredItem() -> StructuredFields.Item {
            StructuredFields.Item(.string(name), parameters: parameters)
        }
    }

    /// Signature metadata parameters serialized on the `Signature-Input` inner list (RFC 9421 §2.3).
    public struct Parameters: Sendable, Equatable {
        /// Creation timestamp in Unix epoch seconds (`created`).
        public var created: Int64?
        /// Expiration timestamp in Unix epoch seconds (`expires`).
        public var expires: Int64?
        /// Unique replay-protection nonce (`nonce`).
        public var nonce: String?
        /// Algorithm identifier (`alg`).
        public var alg: String?
        /// Key identifier (`keyid`).
        public var keyID: String?
        /// Application-specific tag (`tag`).
        public var tag: String?

        /// Creates signature metadata parameters.
        public init(
            created: Int64? = nil,
            expires: Int64? = nil,
            nonce: String? = nil,
            alg: String? = nil,
            keyID: String? = nil,
            tag: String? = nil
        ) {
            self.created = created
            self.expires = expires
            self.nonce = nonce
            self.alg = alg
            self.keyID = keyID
            self.tag = tag
        }

        /// Encodes these parameters as RFC 9651 Structured Field parameters.
        func asStructuredParameters() -> StructuredFields.Parameters {
            var p = StructuredFields.Parameters()
            if let created { p.set("created", to: .integer(created)) }
            if let expires { p.set("expires", to: .integer(expires)) }
            if let nonce { p.set("nonce", to: .string(nonce)) }
            if let alg { p.set("alg", to: .string(alg)) }
            if let keyID { p.set("keyid", to: .string(keyID)) }
            if let tag { p.set("tag", to: .string(tag)) }
            return p
        }

        /// Parses RFC 9421 §2.3 parameters from a `Signature-Input` inner-list parameter set.
        static func from(_ sf: StructuredFields.Parameters) throws(Error) -> Self {
            var result = Self()
            for entry in sf.entries {
                switch entry.key {
                    case "created":
                        guard case .integer(let v) = entry.value else { throw .malformedMetadata }
                        result.created = v
                    case "expires":
                        guard case .integer(let v) = entry.value else { throw .malformedMetadata }
                        result.expires = v
                    case "nonce":
                        guard case .string(let v) = entry.value else { throw .malformedMetadata }
                        result.nonce = v
                    case "alg":
                        guard case .string(let v) = entry.value else { throw .malformedMetadata }
                        result.alg = v
                    case "keyid":
                        guard case .string(let v) = entry.value else { throw .malformedMetadata }
                        result.keyID = v
                    case "tag":
                        guard case .string(let v) = entry.value else { throw .malformedMetadata }
                        result.tag = v
                    default:
                        break  // unknown extension parameters are preserved in the raw inner list
                }
            }
            return result
        }
    }

    /// Result of verifying an incoming RFC 9421 message signature.
    public struct Verified: Sendable, Equatable {
        /// Signature dictionary label (for example, `"sig1"`).
        public let label: String
        /// Covered component identifiers verified by this signature.
        public let components: [Component]
        /// Parsed signature metadata (`created`, `expires`, `keyid`, `nonce`, `alg`, `tag`).
        public let parameters: Parameters
    }

    /// Why signing or verifying an RFC 9421 HTTP message signature failed.
    public enum Error: Swift.Error, Sendable, Equatable {
        /// `Signature` or `Signature-Input` header was missing or not a valid Structured Field Dictionary.
        case missingOrMalformedHeaders
        /// Requested signature label was not found in both `Signature` and `Signature-Input`.
        case labelNotFound
        /// A signature metadata parameter had an invalid type.
        case malformedMetadata
        /// A covered component was duplicated (forbidden by RFC 9421 §2.5).
        case duplicateComponent(String)
        /// A covered component could not be resolved from the message.
        case missingComponent(String)
        /// The `alg` parameter disagreed with the bound key's algorithm.
        case algorithmMismatch
        /// One or more required covered components were absent from `Signature-Input`.
        case missingRequiredComponent(String)
        /// The signature's `expires` timestamp has passed or `created` is too old / in the future.
        case expiredOrInvalidTimestamp
        /// The cryptographic signature verification failed.
        case invalidSignature
        /// Signing failed at the underlying cryptographic primitive.
        case signingFailed
    }

    /// The message being signed or verified (request, or response optionally paired with its request).
    public enum Message: Sendable {
        /// An HTTP request message.
        case request(HTTPRequest)
        /// An HTTP response message, optionally paired with the originating request (for `;req` components).
        case response(HTTPResponse, request: HTTPRequest?)
    }

    // MARK: - Signature Base Construction (RFC 9421 §2.5)

    /// Builds the canonical RFC 9421 §2.5 signature base octets for `message`, `components`, and
    /// the raw `signatureParams` Structured Fields inner list.
    public static func signatureBase(
        for message: Message,
        innerList: StructuredFields.InnerList
    ) throws(Error) -> [UInt8] {
        var seen: [StructuredFields.Item] = []
        var lines: [String] = []
        lines.reserveCapacity(innerList.items.count + 1)

        for item in innerList.items {
            guard case .string(let rawName) = item.bareItem else {
                throw .missingOrMalformedHeaders
            }
            if seen.contains(item) {
                throw .duplicateComponent(rawName)
            }
            seen.append(item)
            guard let serializedID = try? StructuredFields.serialize(item) else {
                throw .missingOrMalformedHeaders
            }
            let value = try resolveComponent(
                name: rawName, parameters: item.parameters, in: message
            )
            lines.append("\(serializedID): \(value)")
        }

        guard let paramsWire = try? StructuredFields.serialize(list: [.innerList(innerList)]) else {
            throw .malformedMetadata
        }
        lines.append("\"@signature-params\": \(paramsWire)")
        return Array(lines.joined(separator: "\n").utf8)
    }

    // MARK: - Signing (RFC 9421 §3.1)

    /// Signs `request`, appending/updating its `Signature-Input` and `Signature` headers.
    public static func sign(
        _ request: inout HTTPRequest,
        label: String = "sig1",
        components: [Component],
        key: SigningKey,
        parameters: Parameters = Parameters()
    ) throws(Error) {
        let (inputVal, sigVal) = try makeHeaders(
            for: .request(request),
            label: label,
            components: components,
            key: key,
            parameters: parameters
        )
        _ = request.headerFields.append(inputVal, for: .signatureInput)
        _ = request.headerFields.append(sigVal, for: .signature)
    }

    /// Signs `response` (optionally referencing `request` for `;req` components), appending
    /// `Signature-Input` and `Signature` headers.
    public static func sign(
        _ response: inout HTTPResponse,
        request: HTTPRequest? = nil,
        label: String = "sig1",
        components: [Component],
        key: SigningKey,
        parameters: Parameters = Parameters()
    ) throws(Error) {
        let (inputVal, sigVal) = try makeHeaders(
            for: .response(response, request: request),
            label: label,
            components: components,
            key: key,
            parameters: parameters
        )
        _ = response.headerFields.append(inputVal, for: .signatureInput)
        _ = response.headerFields.append(sigVal, for: .signature)
    }

    /// Produces `(signatureInput, signature)` header values for `message`.
    public static func makeHeaders(
        for message: Message,
        label: String = "sig1",
        components: [Component],
        key: SigningKey,
        parameters: Parameters = Parameters()
    ) throws(Error) -> (signatureInput: String, signature: String) {
        let params = parameters
        if let explicitAlg = params.alg, explicitAlg != key.algorithm.rawValue {
            throw .algorithmMismatch
        }
        let innerList = StructuredFields.InnerList(
            components.map { $0.asStructuredItem() },
            parameters: params.asStructuredParameters()
        )
        let base = try signatureBase(for: message, innerList: innerList)
        let sigBytes = try computeSignature(base: base, key: key)

        let inputDict = [StructuredFields.DictionaryEntry(key: label, value: .innerList(innerList))]
        let sigDict = [
            StructuredFields.DictionaryEntry(
                key: label, value: .item(StructuredFields.Item(.byteSequence(sigBytes)))
            )
        ]
        guard
            let inputWire = try? StructuredFields.serialize(dictionary: inputDict),
            let sigWire = try? StructuredFields.serialize(dictionary: sigDict)
        else {
            throw .malformedMetadata
        }
        return (inputWire, sigWire)
    }

    /// Returns the current Unix epoch timestamp in seconds (keeps `Foundation` internal).
    public static func currentEpochSeconds() -> Int64 {
        Int64(Date().timeIntervalSince1970)
    }

    // MARK: - Verification (RFC 9421 §3.2)

    /// Verifies a signed `HTTPRequest` against a bound `VerifyingKey` (or key resolver by `keyid`).
    public static func verify(
        _ request: HTTPRequest,
        label: String? = nil,
        requiredComponents: [String] = [],
        maxAgeSeconds: Int64? = nil,
        clockSkewSeconds: Int64 = 60,
        now: Int64 = HTTPMessageSignature.currentEpochSeconds(),
        resolveKey: (_ keyID: String?, _ alg: String?) -> VerifyingKey?
    ) throws(Error) -> Verified {
        try verify(
            message: .request(request),
            headers: request.headerFields,
            label: label,
            requiredComponents: requiredComponents,
            maxAgeSeconds: maxAgeSeconds,
            clockSkewSeconds: clockSkewSeconds,
            now: now,
            resolveKey: resolveKey
        )
    }

    /// Verifies a signed `HTTPResponse` (optionally paired with its `HTTPRequest`).
    public static func verify(
        _ response: HTTPResponse,
        request: HTTPRequest? = nil,
        label: String? = nil,
        requiredComponents: [String] = [],
        maxAgeSeconds: Int64? = nil,
        clockSkewSeconds: Int64 = 60,
        now: Int64 = HTTPMessageSignature.currentEpochSeconds(),
        resolveKey: (_ keyID: String?, _ alg: String?) -> VerifyingKey?
    ) throws(Error) -> Verified {
        try verify(
            message: .response(response, request: request),
            headers: response.headerFields,
            label: label,
            requiredComponents: requiredComponents,
            maxAgeSeconds: maxAgeSeconds,
            clockSkewSeconds: clockSkewSeconds,
            now: now,
            resolveKey: resolveKey
        )
    }

    private static func verify(
        message: Message,
        headers: HTTPFields,
        label: String?,
        requiredComponents: [String],
        maxAgeSeconds: Int64?,
        clockSkewSeconds: Int64,
        now: Int64,
        resolveKey: (_ keyID: String?, _ alg: String?) -> VerifyingKey?
    ) throws(Error) -> Verified {
        guard
            let inputHeader = headers[.signatureInput],
            let sigHeader = headers[.signature],
            let inputDict = try? StructuredFields.parseDictionary(inputHeader),
            let sigDict = try? StructuredFields.parseDictionary(sigHeader),
            !inputDict.isEmpty,
            !sigDict.isEmpty
        else {
            throw .missingOrMalformedHeaders
        }

        let targetEntry: StructuredFields.DictionaryEntry
        if let label {
            guard let found = inputDict.first(where: { $0.key == label }) else {
                throw .labelNotFound
            }
            targetEntry = found
        }
        else {
            targetEntry = inputDict[0]
        }

        guard case .innerList(let innerList) = targetEntry.value else {
            throw .missingOrMalformedHeaders
        }
        guard
            let sigEntry = sigDict.first(where: { $0.key == targetEntry.key }),
            case .item(let sigItem) = sigEntry.value,
            case .byteSequence(let sigBytes) = sigItem.bareItem
        else {
            throw .labelNotFound
        }

        let parsedParams = try Parameters.from(innerList.parameters)

        // Enforce timestamp bounds (RFC 9421 §2.3 / §7.2)
        if let expires = parsedParams.expires, now > expires &+ clockSkewSeconds {
            throw .expiredOrInvalidTimestamp
        }
        if let created = parsedParams.created {
            if created > now &+ clockSkewSeconds {
                throw .expiredOrInvalidTimestamp
            }
            if let maxAgeSeconds, now - created > maxAgeSeconds &+ clockSkewSeconds {
                throw .expiredOrInvalidTimestamp
            }
        }
        else if maxAgeSeconds != nil {
            throw .expiredOrInvalidTimestamp
        }

        var components: [Component] = []
        components.reserveCapacity(innerList.items.count)
        for item in innerList.items {
            guard case .string(let name) = item.bareItem else {
                throw .missingOrMalformedHeaders
            }
            components.append(Component(name, parameters: item.parameters))
        }
        for reqName in requiredComponents {
            guard components.contains(where: { $0.name == reqName }) else {
                throw .missingRequiredComponent(reqName)
            }
        }

        guard let key = resolveKey(parsedParams.keyID, parsedParams.alg) else {
            throw .invalidSignature
        }
        if let declaredAlg = parsedParams.alg, declaredAlg != key.algorithm.rawValue {
            throw .algorithmMismatch
        }

        let base = try signatureBase(for: message, innerList: innerList)
        guard verifyCryptographic(signature: sigBytes, over: base, key: key) else {
            throw .invalidSignature
        }
        return Verified(label: targetEntry.key, components: components, parameters: parsedParams)
    }

    // MARK: - Component Resolution (RFC 9421 §2.1 & §2.2)

    private static func resolveComponent(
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
            case .request(let req): fields = req.headerFields
            case .response(let res, _): fields = res.headerFields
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
                        separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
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
        return String(decoding: bytes, as: UTF8.self)
    }

    // MARK: - Cryptographic Primitives (RFC 9421 §3.3)

    private static func computeSignature(base: [UInt8], key: SigningKey) throws(Error) -> [UInt8] {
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

    private static func verifyCryptographic(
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
