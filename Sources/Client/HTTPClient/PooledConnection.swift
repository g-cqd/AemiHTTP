//
//  PooledConnection.swift
//  HTTPClient
//
//  Leased connection handle returned by ``HTTPConnectionPool/acquire(_:)``.
//

/// A leased handle returned by ``HTTPConnectionPool/acquire(_:)``: either a shared multiplexed
/// HTTP/2 or HTTP/3 driver, or an exclusively leased HTTP/1.1 keep-alive connection.
enum PooledConnection: Sendable {
    case http1(HTTPClientConnection, fresh: Bool)
    case http2(HTTP2ClientDriver, fresh: Bool)
    case http3(HTTP3ClientDriver, fresh: Bool)

    var isFresh: Bool {
        switch self {
            case .http1(_, let fresh), .http2(_, let fresh), .http3(_, let fresh):
                fresh
        }
    }
}
