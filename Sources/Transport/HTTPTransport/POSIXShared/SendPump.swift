//
//  SendPump.swift
//  HTTPTransport
//
//  The parts of an event-driven send that the readiness backbones (kqueue, epoll) share: how far a
//  step got, how a step completes or re-arms, and the drain loops over one buffer and over a
//  head + body gather. Each backbone supplies only its syscall and its event loop. Every syscall and
//  re-arm runs through the connection's ``DescriptorGate`` (CWE-672).
//

internal import HTTPCore

#if canImport(Darwin)
    internal import Darwin
#elseif canImport(Glibc)
    internal import Glibc
#elseif canImport(Musl)
    internal import Musl
#endif

/// Completion, re-arming and drain loops for event-driven sends.
enum SendPump {
    /// Completes a send step: resumes on success or failure, or re-arms at the offset reached.
    ///
    /// A `nil` step means the gate was sealed: the connection closed, and its number must not be
    /// touched again.
    static func finish(
        _ step: SendStep?,
        syscall: String,
        once: OnceResumer<Void>,
        resumeAt: (Int) -> Void
    ) {
        switch step {
            case nil:
                once.resume(throwing: TransportError.closed)
            case .done:
                once.resume(returning: ())
            case .failed(let code):
                once.resume(throwing: TransportError.ioFailed("\(syscall) errno \(code)"))
            case .fileEnded(let short):
                once.resume(
                    throwing: TransportError.ioFailed(
                        "sendFile: file ended \(short) octet(s) short of the framed length"
                    )
                )
            case .wouldBlock(let offset):
                resumeAt(offset)
        }
    }

    /// Registers writability interest through `gate`; a sealed gate or a refused registration fails
    /// the send rather than parking it behind a registration that can never fire.
    static func armWritable(
        gate: DescriptorGate,
        loop: some WritableReadiness,
        once: OnceResumer<Void>,
        _ handler: @escaping @Sendable () -> Void
    ) {
        let registered = gate.withOpen { descriptor in
            loop.waitWritable(descriptor, handler)
        }
        if registered != true {
            once.resume(throwing: TransportError.closed)
        }
    }

    /// Writes `bytes[offset...]` with `write` until done, blocked or failed.
    ///
    /// `write` is one non-blocking syscall returning the octets written or `-1` with `errno` set.
    static func drain(
        _ bytes: [UInt8],
        from offset: Int,
        write: (UnsafeRawPointer?, Int) -> Int
    ) -> SendStep {
        bytes.withUnsafeBytes { raw in
            var offset = offset
            while offset < raw.count {
                let start = unsafe raw.baseAddress?.advanced(by: offset)
                let written = unsafe write(start, raw.count - offset)
                switch progress(written, at: offset) {
                    case .advanced(let count):
                        offset += count
                    case .retry:
                        continue
                    case .stop(let step):
                        return step
                }
            }
            return .done
        }
    }

    /// Writes `head` then `body` from the combined `offset` with `gather` until done, blocked or
    /// failed.
    ///
    /// `gather` is one non-blocking scatter-gather syscall (`writev(2)`, or `sendmsg(2)` with its
    /// flags) over the vectors it is given.
    static func drain(
        head: [UInt8],
        body: [UInt8],
        from offset: Int,
        gather: (inout [iovec]) -> Int
    ) -> SendStep {
        let total = head.count + body.count
        return head.withUnsafeBytes { headRaw in
            body.withUnsafeBytes { bodyRaw in
                guard let headBase = headRaw.baseAddress, let bodyBase = bodyRaw.baseAddress else {
                    // Both buffers are non-empty by construction (body guarded, head is the status line).
                    return SendStep.done
                }
                var offset = offset
                while offset < total {
                    // The unwritten tail: within the head (head slice + whole body), or past it.
                    var vectors =
                        offset < head.count
                        ? unsafe [
                            vector(headBase + offset, head.count - offset),
                            vector(bodyBase, body.count)
                        ]
                        : unsafe [vector(bodyBase + (offset - head.count), total - offset)]
                    switch progress(unsafe gather(&vectors), at: offset) {
                        case .advanced(let count):
                            offset += count
                        case .retry:
                            continue
                        case .stop(let step):
                            return step
                    }
                }
                return .done
            }
        }
    }

    /// What one syscall result means for the drain loop.
    private enum Progress {
        case advanced(Int)
        /// Interrupted before any octet (`EINTR`): try again (audit T-F3).
        case retry
        case stop(SendStep)
    }

    /// Classifies a syscall's return value at `offset`, reading `errno` when it failed.
    private static func progress(_ written: Int, at offset: Int) -> Progress {
        if written > 0 {
            return .advanced(written)
        }
        if written < 0, errno == EINTR {
            return .retry
        }
        if written < 0, errno == EAGAIN || errno == EWOULDBLOCK {
            return .stop(.wouldBlock(offset: offset))
        }
        return .stop(.failed(errno: errno))
    }

    private static func vector(_ base: UnsafeRawPointer, _ length: Int) -> iovec {
        // The syscalls read `iov_base` as const; the C struct declares a mutable pointer.
        unsafe iovec(iov_base: UnsafeMutableRawPointer(mutating: base), iov_len: length)
    }
}
