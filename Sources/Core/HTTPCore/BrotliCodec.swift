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
            return unsafe encodeOneShot(input: input, capacity: bound) { dst, cap, src, len in
                Int(unsafe cbrotli_compress(dst, cap, src, len, q))
            }
        #elseif canImport(Compression)
            _ = quality
            let capacity = input.count + (input.count / 2) + 64
            return unsafe encodeOneShot(input: input, capacity: capacity) { dst, cap, src, len in
                unsafe compression_encode_buffer(dst, cap, src, len, nil, COMPRESSION_BROTLI)
            }
        #else
            _ = quality
            return nil
        #endif
    }

    #if canImport(CBrotli) || canImport(Compression)
        @unsafe
        private static func encodeOneShot(
            input: [UInt8],
            capacity: Int,
            body: (UnsafeMutablePointer<UInt8>, Int, UnsafePointer<UInt8>, Int) -> Int
        ) -> [UInt8]? {
            guard capacity > 0 else {
                return nil
            }
            var destination = [UInt8](repeating: 0, count: capacity)
            let written: Int = input.withUnsafeBufferPointer { src in
                destination.withUnsafeMutableBufferPointer { dst in
                    guard let srcBase = src.baseAddress, let dstBase = dst.baseAddress else {
                        return 0
                    }
                    return unsafe body(dstBase, capacity, srcBase, src.count)
                }
            }
            guard written > 0 else {
                return nil
            }
            destination.removeLast(destination.count - written)
            return destination
        }
    #endif
}
