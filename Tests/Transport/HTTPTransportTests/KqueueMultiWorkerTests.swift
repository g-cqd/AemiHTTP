#if canImport(Darwin)

    import Darwin
    import Dispatch
    import Synchronization
    import Testing

    @testable import HTTPTransport

    @Suite("KqueueEventLoop Multi-Worker Pool")
    struct KqueueMultiWorkerTests {
        private static func makeNonBlockingPipe() throws -> (readFD: Int32, writeFD: Int32) {
            var fds: [Int32] = [-1, -1]
            guard unsafe pipe(&fds) == 0 else {
                throw TransportError.ioFailed("pipe failed (errno \(errno))")
            }
            for fd in fds {
                let flags = fcntl(fd, F_GETFL, 0)
                _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
            }
            return (fds[0], fds[1])
        }

        @Test("Free worker steals readiness while another worker is occupied")
        func workStealingWhileOneWorkerBlocked() throws {
            let loop = try KqueueEventLoop(workers: 4)
            loop.start()
            defer { loop.stop() }

            let pipeA = try Self.makeNonBlockingPipe()
            let pipeB = try Self.makeNonBlockingPipe()
            defer {
                loop.closeDescriptor(pipeA.readFD)
                loop.closeDescriptor(pipeB.readFD)
                close(pipeA.writeFD)
                close(pipeB.writeFD)
            }

            let workerBlocked = DispatchSemaphore(value: 0)
            let releaseBlocked = DispatchSemaphore(value: 0)
            let pipeBReady = DispatchSemaphore(value: 0)

            // Pipe A's handler intentionally blocks one worker thread.
            #expect(
                loop.waitReadable(pipeA.readFD) {
                    workerBlocked.signal()
                    _ = releaseBlocked.wait(timeout: .now() + .seconds(2))
                }
            )
            // Pipe B's handler must still run promptly on another worker in the shared pool.
            #expect(
                loop.waitReadable(pipeB.readFD) {
                    pipeBReady.signal()
                }
            )

            var byte: UInt8 = 1
            _ = unsafe write(pipeA.writeFD, &byte, 1)
            #expect(workerBlocked.wait(timeout: .now() + .seconds(2)) == .success)

            _ = unsafe write(pipeB.writeFD, &byte, 1)
            #expect(pipeBReady.wait(timeout: .now() + .seconds(2)) == .success)

            releaseBlocked.signal()
        }

        @Test("stop() wakes every parked worker and drains closeDescriptor completions")
        func stopWakesAllWorkersAndDrainsCloses() throws {
            let loop = try KqueueEventLoop(workers: 4)
            loop.start()

            let pair = try Self.makeNonBlockingPipe()
            defer { close(pair.writeFD) }

            let closed = DispatchSemaphore(value: 0)
            loop.closeDescriptor(pair.readFD) {
                closed.signal()
            }
            #expect(closed.wait(timeout: .now() + .seconds(2)) == .success)

            loop.stop()

            // A close issued after stop() must still execute rather than hanging forever.
            let pair2 = try Self.makeNonBlockingPipe()
            defer { close(pair2.writeFD) }
            let postStopClosed = DispatchSemaphore(value: 0)
            loop.closeDescriptor(pair2.readFD) {
                postStopClosed.signal()
            }
            #expect(postStopClosed.wait(timeout: .now() + .seconds(2)) == .success)
        }
    }

#endif
