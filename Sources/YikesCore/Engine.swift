import Foundation

/// A security event reported by the extension.
public struct SecurityEvent: Identifiable, Hashable, Sendable {
    public enum Kind: String, Sendable {
        case fileBlocked
        case execBlocked
    }

    public let id = UUID()
    public let date: Date
    public let kind: Kind
    /// Protection that fired.
    public let protectionID: String?
    /// File that was accessed (file events) or executable (exec events).
    public let path: String
    public let processPath: String
    public let processName: String
    public let pid: Int32
    /// Together with `pid`, identifies this exact process (pids are reused).
    public var pidVersion: Int32?
    public var isWrite: Bool?
    public let args: String?
    public let ppid: Int32
    /// Ancestors of the process, nearest first (e.g. ["bash", "Terminal"]).
    public var lineage: [String] = []
    /// The user was already asked about it.
    public var prompted = false
    /// The user allowed it when asked.
    public var allowed = false
    /// Refused without an alert or a question (only kept in history).
    public var quiet = false
    /// What an attacker gets from the file.
    public var risk: String?
    /// The program macOS holds responsible for the process, usually the app it came from.
    public var responsiblePath: String?
    public let detail: String?

    public init(date: Date, kind: Kind, protectionID: String?, path: String, processPath: String,
                processName: String, pid: Int32, ppid: Int32 = 0, args: String? = nil, detail: String? = nil) {
        self.ppid = ppid
        self.date = date
        self.kind = kind
        self.protectionID = protectionID
        self.path = path
        self.processPath = processPath
        self.processName = processName
        self.pid = pid
        self.args = args
        self.detail = detail
    }
}

/// One item of setup the user has to complete before the extension works.
public struct SetupStep: Identifiable, Hashable, Sendable {
    public enum Action: Hashable, Sendable {
        case openURL(URL)
        case activateExtension
        case none
    }

    public let id: String
    public let title: String
    public let detail: String
    public let done: Bool
    public let action: Action

    public init(id: String, title: String, detail: String, done: Bool, action: Action) {
        self.id = id
        self.title = title
        self.detail = detail
        self.done = done
        self.action = action
    }
}

public struct SetupStatus: Sendable {
    public var running: Bool
    public var steps: [SetupStep]
    public var ready: Bool { steps.allSatisfy(\.done) }

    public init(running: Bool, steps: [SetupStep]) {
        self.running = running
        self.steps = steps
    }
}
