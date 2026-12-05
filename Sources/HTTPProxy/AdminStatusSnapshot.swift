//
//  AdminStatusSnapshot.swift
//  HTTPProxy
//
//  Serializable live status snapshot returned by `AdminControlPlane` (`GET /admin/v1/status`).
//

/// Serializable live status snapshot returned by `GET /admin/v1/status`.
public struct AdminStatusSnapshot: Codable, Sendable, Equatable {
    /// Summary of one supervised OS replica.
    public struct ProcessSummary: Codable, Sendable, Equatable {
        /// Logical process group name.
        public let name: String
        /// Zero-based replica index.
        public let index: Int
        /// Live OS PID, or `nil` while stopped/restarting.
        public let pid: Int32?
        /// Whether this replica is currently running.
        public let running: Bool
        /// Cumulative crash-restart count.
        public let restarts: Int
        /// Whether OTP `RestartIntensity` escalation has tripped for this group.
        public let escalated: Bool

        /// Creates a process summary.
        public init(
            name: String,
            index: Int,
            pid: Int32?,
            running: Bool,
            restarts: Int,
            escalated: Bool
        ) {
            self.name = name
            self.index = index
            self.pid = pid
            self.running = running
            self.restarts = restarts
            self.escalated = escalated
        }
    }

    /// Logical service or stack name.
    public let service: String
    /// Current OS process ID.
    public let pid: Int32
    /// Supervised child process summaries.
    public let processes: [ProcessSummary]
    /// Proxied upstream pool snapshots keyed by site name.
    public let sites: [String: [UpstreamHealthSnapshot]]

    /// Creates an admin status snapshot.
    public init(
        service: String,
        pid: Int32,
        processes: [ProcessSummary],
        sites: [String: [UpstreamHealthSnapshot]]
    ) {
        self.service = service
        self.pid = pid
        self.processes = processes
        self.sites = sites
    }
}
