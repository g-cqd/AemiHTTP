internal import HTTPCore

/// Final response head returned when a multiplexed HTTP/2 or HTTP/3 stream receives its response headers.
struct MultiplexedStreamHead: Sendable {
    let status: HTTPStatus
    let headerFields: HTTPFields
}
