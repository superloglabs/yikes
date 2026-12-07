import Foundation

/// What the app and the Endpoint Security extension share: identities, file locations and the
/// XPC interface the app uses to switch protection and add exceptions.
public enum YikesIDs {
    public static let teamID = "HD5775RQJH"
    public static let appID = "sh.yikes.Yikes"
    public static let extensionID = "sh.yikes.Yikes.EndpointSecurity"
    /// Must match NSEndpointSecurityMachServiceName in the extension's Info.plist (scripts/build-dev.sh).
    public static let machServiceName = "\(teamID).\(extensionID).xpc"

    /// Root-owned directory the extension keeps its state and event log in.
    public static let dataDir = "/Library/Application Support/Yikes"
    public static let statePath = dataDir + "/state.json"
    public static let eventLogPath = dataDir + "/native-events.jsonl"

    /// Only the Yikes app from this team may control the extension.
    public static let appRequirement =
        "identifier \"\(appID)\" and anchor apple generic and certificate leaf[subject.OU] = \"\(teamID)\""
    /// The app only talks to the extension from this team.
    public static let extensionRequirement =
        "identifier \"\(extensionID)\" and anchor apple generic and certificate leaf[subject.OU] = \"\(teamID)\""
}

/// Persistent state, owned by the extension.
public struct ExtensionState: Codable, Equatable, Sendable {
    public var enabled = true
    /// Apps the user allowed from block alerts, per protection id.
    public var allowedApps: [String: [ProcessMatcher]] = [:]

    public init() {}
}

/// XPC interface vended by the extension. Arguments are JSON where the type isn't plain.
@objc public protocol YikesControl {
    /// Replies with JSON-encoded ExtensionState.
    func getState(reply: @escaping (Data?) -> Void)
    func setEnabled(_ enabled: Bool, reply: @escaping (Bool) -> Void)
    /// `matcher` is a JSON-encoded ProcessMatcher.
    func allowApp(_ matcher: Data, protectionID: String, reply: @escaping (Bool) -> Void)
    func removeApp(_ matcher: Data, protectionID: String, reply: @escaping (Bool) -> Void)
    /// Lets one running process through this protection until it exits.
    func allowProcess(_ pid: Int32, pidVersion: Int32, protectionID: String, reply: @escaping (Bool) -> Void)
}
