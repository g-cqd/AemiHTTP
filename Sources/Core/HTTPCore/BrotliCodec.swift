#if canImport(CBrotli)
    internal import CBrotli
#endif
#if canImport(Compression)
    internal import Compression
#endif

/// Cross-platform RFC 7932 Brotli one-shot codec.
///
/// Uses `CBrotli` (libbrotli, quality `0...11`) when the `Brotli` package trait is enabled
/// (supporting Linux & macOS at offline quality 11), falling back to Apple's `Compression`
/// framework on Darwin when the trait is disabled.
public enum BrotliCodec {
    /// True when a Brotli encoder is available on the current build configuration.
    public static var isAvailable: Bool {
        #if canImport(CBrotli) || canImport(Compression)
            true
        #else
            false
        #endif
    }

    /// Compresses `input` into a raw RFC 7932 Brotli stream at `quality` (`0...11`, clamped).
    ///
    /// Returns `nil` if empty, unavailable on the current platform, or compression fails.
    public static func compress(_ input: [UInt8], quality: Int = 11) -> [UInt8]? {
        guard !input.isEmpty else {
            return nil
        }
        #if canImport(CBrotli)
            let q = Int32(min(max(quality, 0), 11))
            let bound = cbrotli_compress_bound(input.count)
            guard bound > 0 else {
                return nil
            }
            var destination = [UInt8](repeating: 0, count: bound)
            let written: Int = input.withUnsafeBufferPointer { src in
                destination.withUnsafeMutableBufferPointer { dst in
                    guard let srcBase = src.baseAddress, let dstBase = dst.baseAddress else {
                        return 0
                    }
                    return Int(unsafe cbrotli_compress(dstBase, bound, srcBase, src.count, q))
                }
            }
            guard written > 0 else {
                return nil
            }
            destination.removeSubrange(written ..< destination.count)
            return destination
        #elseif canImport(Compression)
            _ = quality
            let capacity = input.count + (input.count / 2) + 64
            var destination = [UInt8](repeating: 0, count: capacity)
            let written: Int = input.withUnsafeBufferPointer { src in
                destination.withUnsafeMutableBufferPointer { dst in
                    guard let srcBase = src.baseAddress, let dstBase = dst.baseAddress else {
                        return 0
                    }
                    return unsafe compression_encode_buffer(
                        dstBase,
                        capacity,
                        srcBase,
                        src.count,
                        nil,
                        COMPRESSION_BROTLI
                    )
                }
            }
            guard written > 0 else {
                return nil
            }
            destination.removeSubrange(written ..< destination.count)
            return destination
        #else
            _ = quality
            return nil
        #endif
    }
}
