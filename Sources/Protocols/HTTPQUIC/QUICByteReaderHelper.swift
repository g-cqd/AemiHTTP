internal import HTTPCore

extension ByteReader {
    mutating func takeBytes(_ count: Int, from source: [UInt8]) -> [UInt8]? {
        guard count >= 0, count <= remaining else {
            return nil
        }
        let start = position
        guard advance(by: count) else {
            return nil
        }
        return count == 0 ? [] : Array(source[start ..< (start + count)])
    }
}
