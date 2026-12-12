//
//  DeflateLevel.swift
//  HTTPDeflate
//
//  The compressor's effort knob. Four grades: `store` (RFC 1951 §3.2.4 stored blocks only — framing
//  without compression), `fast` (greedy matching, short hash chains — zlib's low levels), `balanced`
//  (lazy matching with zlib level-6's tuning — the default everywhere a content coding compresses on
//  the fly), and `best` (deep hash-chain lazy matching with zlib level-9's tuning — for offline
//  static precompression paid once at build time). Each grade fixes the match-finder parameters, so
//  equal input at equal level always yields equal output.
//

/// The compression effort grade (fixed match-finder tuning per grade).
public enum DeflateLevel: Sendable, Equatable {
    /// Stored blocks only — no matching, no Huffman coding. The cheapest valid DEFLATE stream.
    case store
    /// Greedy matching over short hash chains (zlib's fast levels): better ratio than `store` at a
    /// fraction of `balanced`'s CPU.
    case fast
    /// Lazy matching with zlib level-6 tuning — the ratio/CPU balance the content codings default to.
    case balanced
    /// Deep lazy matching with zlib level-9 tuning — maximum offline static compression ratio.
    case best

    /// The match the lazy evaluator accepts without trying to better it at the next position.
    @usableFromInline
    var maxLazy: Int {
        switch self {
            case .store, .fast:
                0
            case .balanced:
                16
            case .best:
                258
        }
    }

    /// A match this long stops the chain walk (zlib's `nice_length`).
    @usableFromInline
    var niceLength: Int {
        switch self {
            case .store, .fast:
                16
            case .balanced:
                128
            case .best:
                258
        }
    }

    /// The most hash-chain candidates examined per position (zlib's `max_chain`).
    @usableFromInline
    var maxChain: Int {
        switch self {
            case .store, .fast:
                16
            case .balanced:
                128
            case .best:
                4_096
        }
    }

    /// A current match at least this long halves the chain-walk budget (zlib's `good_length`).
    @usableFromInline
    var goodLength: Int {
        switch self {
            case .store, .fast:
                4
            case .balanced:
                8
            case .best:
                32
        }
    }
}
