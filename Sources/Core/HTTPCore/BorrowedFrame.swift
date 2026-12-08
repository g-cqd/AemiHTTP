//
//  BorrowedFrame.swift
//  HTTPCore
//
//  One complete protocol frame seen IN PLACE (RFC 9113 §4.1 for HTTP/2, RFC 9114 §7.1 for HTTP/3).
//  A decoder's owned frame copies its payload into a fresh `[UInt8]`; this view borrows the octets
//  where they already are, in the connection's or stream's rolling receive buffer, and hands them to
//  the decoders that already accept a `RawSpan` (SETTINGS, HPACK, QPACK). Being `~Escapable`, the
//  compiler statically guarantees the view cannot outlive that buffer, so the only copies left are the
//  ones a handler deliberately makes for a value that must escape the borrow — a DATA chunk becoming
//  an event, or a blocked field section held until QPACK unblocks it. Audit CR-F18.
//

/// One complete frame, borrowed in place from the buffer it arrived in.
///
/// `Header` is what the protocol knows about the frame before its payload: the HTTP/2 frame header,
/// or the HTTP/3 frame type.
package struct BorrowedFrame<Header>: ~Escapable {
    /// The frame header or type.
    package let header: Header

    /// The frame payload, borrowed, never copied.
    package let payload: RawSpan

    /// Creates a view of a frame whose payload octets live in the caller's buffer.
    @_lifetime(copy payload)
    package init(header: Header, payload: RawSpan) {
        self.header = header
        self.payload = payload
    }
}
