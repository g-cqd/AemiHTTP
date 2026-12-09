import Dispatch
import Foundation
import Synchronization
import Testing

@testable import HTTPCore

@Suite("DescriptorGate Concurrency")
struct DescriptorGateConcurrencyTests {
    @Test("Allows concurrent withOpen callers while seal() drains all in-flight operations")
    func concurrentWithOpenAndSealDrain() {
        let gate = DescriptorGate(42)
        let bothEntered = DispatchSemaphore(value: 0)
        let allowExit = DispatchSemaphore(value: 0)
        let enteredCount = Mutex(0)
        let sealFinished = Mutex(false)
        let group = DispatchGroup()

        for _ in 0 ..< 2 {
            group.enter()
            DispatchQueue.global(qos: .userInitiated)
                .async {
                    let fd: Int32? = gate.withOpen { raw in
                        let now = enteredCount.withLock { count -> Int in
                            count += 1
                            return count
                        }
                        if now == 2 { bothEntered.signal() }
                        allowExit.wait()
                        return raw
                    }
                    #expect(fd == 42)
                    group.leave()
                }
        }

        // Both threads must enter `withOpen` concurrently without deadlocking on one mutex.
        let enteredInTime = bothEntered.wait(timeout: .now() + .seconds(2))
        #expect(enteredInTime == .success)

        // Start sealing on a third thread; it must wait until both in-flight callers exit.
        let sealGroup = DispatchGroup()
        sealGroup.enter()
        DispatchQueue.global(qos: .userInitiated)
            .async {
                let firstSeal = gate.seal()
                #expect(firstSeal == true)
                sealFinished.withLock { $0 = true }
                sealGroup.leave()
            }

        // Wait briefly until `withOpen` starts rejecting new callers (meaning `seal()` marked closed).
        var rejectedNew = false
        for _ in 0 ..< 200 {
            if gate.withOpen({ raw in raw >= 0 }) == nil {
                rejectedNew = true
                break
            }
            Thread.sleep(forTimeInterval: 0.001)
        }
        #expect(rejectedNew)
        #expect(sealFinished.withLock(\.self) == false)

        // Release both in-flight callers; `seal()` must now complete.
        allowExit.signal()
        allowExit.signal()
        #expect(group.wait(timeout: .now() + .seconds(2)) == .success)
        #expect(sealGroup.wait(timeout: .now() + .seconds(2)) == .success)
        #expect(sealFinished.withLock(\.self) == true)
        #expect(gate.seal() == false)
        #expect(gate.withOpen { raw in raw >= 0 } == nil)
    }
}
