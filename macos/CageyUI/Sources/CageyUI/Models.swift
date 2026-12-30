import Foundation

// MARK: - SQLite Row Models

public struct SessionRow: Identifiable, Hashable, Sendable {
    public let sessionKey: String
    public let harness: String
    public let conversationId: String?
    public let parentConversationId: String?
    public let title: String?
    public let autoSummary: String?
    public let customLabel: String?
    public let workspacePath: String?
    public let workspaceId: String?
    public let modelName: String?
    public let firstSeenAt: String
    public let lastSeenAt: String
    public let toolCallCount: Int
    public let hostExecCount: Int
    public let requestCount: Int
    public let deniedCount: Int
    public let sshEventCount: Int
    public let alertCount: Int
    public let isSubagentChild: Bool

    public var id: String { sessionKey }

    public var totalEventCount: Int {
        toolCallCount + requestCount + sshEventCount + alertCount
    }

    public var displayName: String {
        if let lbl = customLabel?.trimmingCharacters(in: .whitespacesAndNewlines), !lbl.isEmpty {
            return lbl
        }
        if let t = title?.trimmingCharacters(in: .whitespacesAndNewlines), !t.isEmpty {
            return t
        }
        if let s = autoSummary?.trimmingCharacters(in: .whitespacesAndNewlines), !s.isEmpty {
            return s
        }
        if let cid = conversationId?.trimmingCharacters(in: .whitespacesAndNewlines), !cid.isEmpty {
            return String(cid.prefix(8))
        }
        return sessionKey
    }
}

public struct ToolCallRow: Identifiable, Hashable, Sendable {
    public let toolCallId: String
    public let sessionKey: String
    public let harness: String
    public let conversationId: String?
    public let workspacePath: String?
    public let cwd: String?
    public let stepIdx: Int?
    public let modelName: String?
    public let userPromptPreview: String?
    public let startedAt: String
    public let endedAt: String?
    public let durationMs: Int64?
    public let toolName: String
    public let hostExec: Bool
    public let bypassStripped: Bool
    public let targetSummary: String?
    public let argsJson: String?
    public let hookDecision: String
    public let hookReason: String?
    public let status: String
    public let errorText: String?

    public var id: String { toolCallId }
}

public struct RequestRow: Identifiable, Hashable, Sendable {
    public let id: Int64
    public let timestamp: String
    public let sessionKey: String
    public let toolCallId: String?
    public let harness: String
    public let conversationId: String?
    public let workspacePath: String?
    public let pid: Int?
    public let ppid: Int?
    public let exePath: String?
    public let argvJson: String?
    public let cwd: String?
    public let scheme: String
    public let method: String
    public let host: String
    public let port: Int
    public let path: String
    public let reqHeadersJson: String?
    public let reqBody: String?
    public let reqSizeBytes: Int64
    public let reqBodyTruncated: Bool
    public let reqBodyOmitted: String?
    public let credentialHashesJson: String
    public let credentialBinding: String?
    public let decision: String
    public let decisionSource: String
    public let matchedRuleId: String?
    public let statusCode: Int?
    public let respHeadersJson: String?
    public let respBody: String?
    public let respSizeBytes: Int64
    public let respBodyTruncated: Bool
    public let respBodyOmitted: String?
    public let durationMs: Int64
    public let errorText: String?
}

public struct SSHEventRow: Identifiable, Hashable, Sendable {
    public let id: Int64
    public let timestamp: String
    public let sessionKey: String
    public let toolCallId: String?
    public let harness: String
    public let conversationId: String?
    public let workspacePath: String?
    public let kind: String // "git-sign" | "ssh-auth" | "identity-list" | "mutation-blocked"
    public let keyFingerprint: String?
    public let namespace: String?
    public let remoteHost: String?
    public let remotePort: Int?
    public let decision: String
    public let reason: String?
    public let durationMs: Int64
}

public struct SecurityAlertRow: Identifiable, Hashable, Sendable {
    public let id: Int64
    public let timestamp: String
    public let severity: String
    public let kind: String
    public let sessionKey: String
    public let toolCallId: String?
    public let harness: String
    public let conversationId: String?
    public let workspacePath: String?
    public let bindingId: String?
    public let targetHost: String?
    public let summary: String
    public let detailJson: String?
}

public enum TimelineRow: Identifiable, Hashable, Sendable {
    case toolCall(ToolCallRow)
    case httpRequest(RequestRow, linkedToTool: Bool)
    case sshEvent(SSHEventRow, linkedToTool: Bool)
    case securityAlert(SecurityAlertRow, linkedToTool: Bool)

    public var id: String {
        switch self {
        case .toolCall(let tc):
            return "tc:\(tc.toolCallId)"
        case .httpRequest(let rq, _):
            return "rq:\(rq.id)"
        case .sshEvent(let ev, _):
            return "ssh:\(ev.id)"
        case .securityAlert(let al, _):
            return "al:\(al.id)"
        }
    }

    public var timestamp: String {
        switch self {
        case .toolCall(let tc): return tc.startedAt
        case .httpRequest(let rq, _): return rq.timestamp
        case .sshEvent(let ev, _): return ev.timestamp
        case .securityAlert(let al, _): return al.timestamp
        }
    }

    public var sessionKey: String {
        switch self {
        case .toolCall(let tc): return tc.sessionKey
        case .httpRequest(let rq, _): return rq.sessionKey
        case .sshEvent(let ev, _): return ev.sessionKey
        case .securityAlert(let al, _): return al.sessionKey
        }
    }

    public var conversationId: String? {
        switch self {
        case .toolCall(let tc): return tc.conversationId
        case .httpRequest(let rq, _): return rq.conversationId
        case .sshEvent(let ev, _): return ev.conversationId
        case .securityAlert(let al, _): return al.conversationId
        }
    }
}

public struct RuleProposalRow: Identifiable, Hashable, Sendable {
    public let id: String
    public let createdAt: String
    public let status: String
    public let proposedBy: String
    public let proposalKind: String // "add" | "remove"
    public let targetRuleId: String?
    public let workspacePath: String?
    public let rationale: String
    public let ruleYaml: String
    public let reviewedAt: String?

    public var isRemoval: Bool {
        proposalKind.lowercased() == "remove"
    }
}

public struct BlockedHostStat: Identifiable, Hashable, Sendable {
    public let host: String
    public let count: Int
    public var id: String { host }
}

// MARK: - Policy Rules & 6-Category Project Trust Models

public struct HeaderMatcherPayload: Codable, Hashable, Sendable {
    public var present: Bool?
    public var exact: String?
    public var regex: String?

    public init(present: Bool? = nil, exact: String? = nil, regex: String? = nil) {
        self.present = present
        self.exact = exact
        self.regex = regex
    }
}

public struct RuleScopePayload: Codable, Hashable, Sendable {
    public var type: String
    public var harness: String?
    public var workspace: String?
    public var sessionKey: String?

    public init(type: String, harness: String? = nil, workspace: String? = nil, sessionKey: String? = nil) {
        self.type = type
        self.harness = harness
        self.workspace = workspace
        self.sessionKey = sessionKey
    }
}

public struct RuleMatchPayload: Codable, Hashable, Sendable {
    public var host: String
    public var port: Int?
    public var methods: [String]?
    public var path: String?
    public var headers: [String: HeaderMatcherPayload]?

    public init(
        host: String,
        port: Int? = nil,
        methods: [String]? = nil,
        path: String? = nil,
        headers: [String: HeaderMatcherPayload]? = nil
    ) {
        self.host = host
        self.port = port
        self.methods = methods
        self.path = path
        self.headers = headers
    }
}

public struct PolicyRulePayload: Codable, Hashable, Sendable, Identifiable {
    public var id: String
    public var action: String
    public var scope: RuleScopePayload
    public var match: RuleMatchPayload
    public var rationale: String?
    public var createdAt: String?
    public var sourceToolCallId: String?
    public var sourceSessionKey: String?

    public init(
        id: String,
        action: String,
        scope: RuleScopePayload,
        match: RuleMatchPayload,
        rationale: String? = nil,
        createdAt: String? = nil,
        sourceToolCallId: String? = nil,
        sourceSessionKey: String? = nil
    ) {
        self.id = id
        self.action = action
        self.scope = scope
        self.match = match
        self.rationale = rationale
        self.createdAt = createdAt
        self.sourceToolCallId = sourceToolCallId
        self.sourceSessionKey = sourceSessionKey
    }
}

public struct ActiveRuleRow: Identifiable, Hashable, Sendable {
    public let rule: PolicyRulePayload
    public let isEphemeral: Bool

    public init(rule: PolicyRulePayload, isEphemeral: Bool) {
        self.rule = rule
        self.isEphemeral = isEphemeral
    }

    public var id: String {
        (isEphemeral ? "eph:" : "pers:") + rule.id
    }
}

public struct MountGrantModel: Codable, Hashable, Sendable, Identifiable {
    public var id: String
    public var path: String
    public var mode: String // "read-only" | "read-write"
    public var rationale: String?
    public var createdAt: String?
    public var sourceToolCallId: String?
    public var sourceSessionKey: String?

    public init(
        id: String,
        path: String,
        mode: String,
        rationale: String? = nil,
        createdAt: String? = nil,
        sourceToolCallId: String? = nil,
        sourceSessionKey: String? = nil
    ) {
        self.id = id
        self.path = path
        self.mode = mode
        self.rationale = rationale
        self.createdAt = createdAt
        self.sourceToolCallId = sourceToolCallId
        self.sourceSessionKey = sourceSessionKey
    }
}

public struct LocalhostGrantModel: Codable, Hashable, Sendable, Identifiable {
    public var id: String
    public var mode: String // "ephemeral-test" | "ports"
    public var ports: [Int]?
    public var rationale: String?
    public var createdAt: String?
    public var sourceToolCallId: String?
    public var sourceSessionKey: String?

    public init(
        id: String,
        mode: String,
        ports: [Int]? = nil,
        rationale: String? = nil,
        createdAt: String? = nil,
        sourceToolCallId: String? = nil,
        sourceSessionKey: String? = nil
    ) {
        self.id = id
        self.mode = mode
        self.ports = ports
        self.rationale = rationale
        self.createdAt = createdAt
        self.sourceToolCallId = sourceToolCallId
        self.sourceSessionKey = sourceSessionKey
    }
}

public struct SSHHostGrantModel: Codable, Hashable, Sendable, Identifiable {
    public var id: String
    public var host: String
    public var port: Int
    public var rationale: String?
    public var createdAt: String?
    public var sourceToolCallId: String?
    public var sourceSessionKey: String?

    public init(
        id: String,
        host: String,
        port: Int,
        rationale: String? = nil,
        createdAt: String? = nil,
        sourceToolCallId: String? = nil,
        sourceSessionKey: String? = nil
    ) {
        self.id = id
        self.host = host
        self.port = port
        self.rationale = rationale
        self.createdAt = createdAt
        self.sourceToolCallId = sourceToolCallId
        self.sourceSessionKey = sourceSessionKey
    }
}

public struct DotenvFileGrantModel: Codable, Hashable, Sendable, Identifiable {
    public var id: String
    public var relPath: String
    public var mode: String // "direct-read" | "direct-read-write"
    public var rationale: String?
    public var createdAt: String?
    public var sourceToolCallId: String?
    public var sourceSessionKey: String?

    public init(
        id: String = "",
        relPath: String,
        mode: String,
        rationale: String? = nil,
        createdAt: String? = nil,
        sourceToolCallId: String? = nil,
        sourceSessionKey: String? = nil
    ) {
        self.id = id
        self.relPath = relPath
        self.mode = mode
        self.rationale = rationale
        self.createdAt = createdAt
        self.sourceToolCallId = sourceToolCallId
        self.sourceSessionKey = sourceSessionKey
    }
}

public struct DotenvPolicyModel: Codable, Hashable, Sendable {
    public var mode: String? // "kernel-denied"
    public var directFiles: [DotenvFileGrantModel]?

    public init(mode: String? = "kernel-denied", directFiles: [DotenvFileGrantModel]? = []) {
        self.mode = mode
        self.directFiles = directFiles
    }
}

public struct MCPToolGrantModel: Codable, Hashable, Sendable, Identifiable {
    public var id: String
    public var entry: String
    public var rationale: String?
    public var createdAt: String?
    public var sourceToolCallId: String?
    public var sourceSessionKey: String?

    public init(
        id: String,
        entry: String,
        rationale: String? = nil,
        createdAt: String? = nil,
        sourceToolCallId: String? = nil,
        sourceSessionKey: String? = nil
    ) {
        self.id = id
        self.entry = entry
        self.rationale = rationale
        self.createdAt = createdAt
        self.sourceToolCallId = sourceToolCallId
        self.sourceSessionKey = sourceSessionKey
    }
}

public struct CredentialBindingModel: Codable, Hashable, Sendable, Identifiable {
    public var id: String
    public var provider: String // gcloud | aws | gh | dotenv | command | ssh
    public var profile: String
    public var envVar: String?
    public var dotenvFile: String?
    public var hosts: [String]?
    public var rationale: String?
    public var createdAt: String?
    public var sourceToolCallId: String?
    public var sourceSessionKey: String?

    public init(
        id: String = "",
        provider: String,
        profile: String,
        envVar: String? = nil,
        dotenvFile: String? = nil,
        hosts: [String]? = nil,
        rationale: String? = nil,
        createdAt: String? = nil,
        sourceToolCallId: String? = nil,
        sourceSessionKey: String? = nil
    ) {
        self.id = id
        self.provider = provider
        self.profile = profile
        self.envVar = envVar
        self.dotenvFile = dotenvFile
        self.hosts = hosts
        self.rationale = rationale
        self.createdAt = createdAt
        self.sourceToolCallId = sourceToolCallId
        self.sourceSessionKey = sourceSessionKey
    }
}

public struct HostCommandGrantModel: Codable, Hashable, Sendable, Identifiable {
    public var id: String
    public var argvPrefix: [String]
    public var cwd: String?
    public var lifetime: String // "once" | "workspace"
    public var rationale: String?
    public var createdAt: String?
    public var sourceToolCallId: String?
    public var sourceSessionKey: String?
    public var consumed: Bool?

    public init(
        id: String,
        argvPrefix: [String],
        cwd: String? = nil,
        lifetime: String,
        rationale: String? = nil,
        createdAt: String? = nil,
        sourceToolCallId: String? = nil,
        sourceSessionKey: String? = nil,
        consumed: Bool? = nil
    ) {
        self.id = id
        self.argvPrefix = argvPrefix
        self.cwd = cwd
        self.lifetime = lifetime
        self.rationale = rationale
        self.createdAt = createdAt
        self.sourceToolCallId = sourceToolCallId
        self.sourceSessionKey = sourceSessionKey
        self.consumed = consumed
    }
}

public struct ProjectProfileModel: Codable, Hashable, Sendable, Identifiable {
    public var version: Int?
    public var workspaceId: String
    public var workspacePath: String
    public var mode: String?
    public var effectiveMode: String?
    public var bypassExpiresAt: String?
    public var updatedAt: String?
    public var networkRules: [PolicyRulePayload]?
    public var filesystemMounts: [MountGrantModel]?
    public var localhost: LocalhostGrantModel?
    public var sshHosts: [SSHHostGrantModel]?
    public var dotenvPolicy: DotenvPolicyModel?
    public var allowedMcpTools: [MCPToolGrantModel]?
    public var credentialBindings: [CredentialBindingModel]?
    public var hostCommands: [HostCommandGrantModel]?

    public var id: String { workspaceId }

    public var resolvedProjectMode: String {
        let eff = (effectiveMode ?? mode ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return eff.isEmpty ? "steady" : eff
    }

    public var totalGrantCount: Int {
        (networkRules?.count ?? 0)
            + (filesystemMounts?.count ?? 0)
            + (localhost != nil ? 1 : 0)
            + (sshHosts?.count ?? 0)
            + (dotenvPolicy?.directFiles?.count ?? 0)
            + (allowedMcpTools?.count ?? 0)
            + (credentialBindings?.count ?? 0)
            + (hostCommands?.count ?? 0)
    }

    public init(
        version: Int? = 1,
        workspaceId: String,
        workspacePath: String,
        mode: String? = nil,
        effectiveMode: String? = nil,
        bypassExpiresAt: String? = nil,
        updatedAt: String? = nil,
        networkRules: [PolicyRulePayload]? = [],
        filesystemMounts: [MountGrantModel]? = [],
        localhost: LocalhostGrantModel? = nil,
        sshHosts: [SSHHostGrantModel]? = [],
        dotenvPolicy: DotenvPolicyModel? = DotenvPolicyModel(),
        allowedMcpTools: [MCPToolGrantModel]? = [],
        credentialBindings: [CredentialBindingModel]? = [],
        hostCommands: [HostCommandGrantModel]? = []
    ) {
        self.version = version
        self.workspaceId = workspaceId
        self.workspacePath = workspacePath
        self.mode = mode
        self.effectiveMode = effectiveMode
        self.bypassExpiresAt = bypassExpiresAt
        self.updatedAt = updatedAt
        self.networkRules = networkRules
        self.filesystemMounts = filesystemMounts
        self.localhost = localhost
        self.sshHosts = sshHosts
        self.dotenvPolicy = dotenvPolicy
        self.allowedMcpTools = allowedMcpTools
        self.credentialBindings = credentialBindings
        self.hostCommands = hostCommands
    }
}

public struct CustomRulePayload: Codable, Hashable, Sendable {
    public var id: String?
    public var action: String
    public var scope: RuleScopePayload
    public var match: RuleMatchPayload
    public var rationale: String?
    public var sourceToolCallId: String?
    public var sourceSessionKey: String?

    public init(
        id: String? = nil,
        action: String,
        scope: RuleScopePayload,
        match: RuleMatchPayload,
        rationale: String? = nil,
        sourceToolCallId: String? = nil,
        sourceSessionKey: String? = nil
    ) {
        self.id = id
        self.action = action
        self.scope = scope
        self.match = match
        self.rationale = rationale
        self.sourceToolCallId = sourceToolCallId
        self.sourceSessionKey = sourceSessionKey
    }
}

// MARK: - Approval & Hardware-Tap HUD Models

public struct PendingApprovalModel: Codable, Hashable, Sendable, Identifiable {
    public let requestId: String
    public let kind: String? // "http_request" | "tool_request" | "mcp_tool" | "ssh_connect" | "git_push"
    public let expiresAt: String?
    public let remainingSeconds: Int?
    public let harness: String
    public let sessionKey: String
    public let sessionDisplayName: String?
    public let conversationId: String?
    public let workspacePath: String?
    public let pid: Int?
    public let binary: String?
    public let argv: [String]?
    public let scheme: String?
    public let method: String?
    public let methods: [String]?
    public let host: String?
    public let hosts: [String]?
    public let port: Int?
    public let path: String?
    public let toolName: String?
    public let summary: String?
    public let rationale: String?
    public let gitContext: String?
    public let redactedHeaders: [String: [String]]?

    public var id: String { requestId }

    public var effectiveKind: String {
        let k = (kind ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        return k.isEmpty ? "http_request" : k
    }

    public var isHTTPPrompt: Bool {
        effectiveKind == "http_request"
    }

    public var hasNetworkRuleTarget: Bool {
        if isHTTPPrompt { return true }
        if toolName == "request_network_access" { return true }
        if toolName == "request_credential_binding" {
            if let hs = hosts, !hs.isEmpty { return true }
            if let h = host, !h.isEmpty { return true }
        }
        return false
    }

    public var displayTitle: String {
        if let name = sessionDisplayName, !name.isEmpty {
            return name
        }
        if let cid = conversationId, !cid.isEmpty {
            return String(cid.prefix(8))
        }
        return sessionKey
    }

    public init(
        requestId: String,
        kind: String? = "http_request",
        expiresAt: String? = nil,
        remainingSeconds: Int? = 25,
        harness: String,
        sessionKey: String,
        sessionDisplayName: String? = nil,
        conversationId: String? = nil,
        workspacePath: String? = nil,
        pid: Int? = nil,
        binary: String? = nil,
        argv: [String]? = nil,
        scheme: String? = "https",
        method: String? = "GET",
        methods: [String]? = nil,
        host: String? = nil,
        hosts: [String]? = nil,
        port: Int? = 443,
        path: String? = "/",
        toolName: String? = nil,
        summary: String? = nil,
        rationale: String? = nil,
        gitContext: String? = nil,
        redactedHeaders: [String: [String]]? = nil
    ) {
        self.requestId = requestId
        self.kind = kind
        self.expiresAt = expiresAt
        self.remainingSeconds = remainingSeconds
        self.harness = harness
        self.sessionKey = sessionKey
        self.sessionDisplayName = sessionDisplayName
        self.conversationId = conversationId
        self.workspacePath = workspacePath
        self.pid = pid
        self.binary = binary
        self.argv = argv
        self.scheme = scheme
        self.method = method
        self.methods = methods
        self.host = host
        self.hosts = hosts
        self.port = port
        self.path = path
        self.toolName = toolName
        self.summary = summary
        self.rationale = rationale
        self.gitContext = gitContext
        self.redactedHeaders = redactedHeaders
    }
}

public struct HardwareTapEventModel: Codable, Hashable, Sendable, Identifiable {
    public let tapId: String
    public let kind: String // "git-sign" | "ssh-auth"
    public let sessionKey: String
    public let workspacePath: String?
    public let repoName: String?
    public let remoteHost: String?
    public let keyLabel: String?
    public let message: String

    public var id: String { tapId }

    public init(
        tapId: String,
        kind: String,
        sessionKey: String,
        workspacePath: String? = nil,
        repoName: String? = nil,
        remoteHost: String? = nil,
        keyLabel: String? = nil,
        message: String
    ) {
        self.tapId = tapId
        self.kind = kind
        self.sessionKey = sessionKey
        self.workspacePath = workspacePath
        self.repoName = repoName
        self.remoteHost = remoteHost
        self.keyLabel = keyLabel
        self.message = message
    }
}

public struct HarnessCoverageModel: Codable, Hashable, Sendable, Identifiable {
    public let harness: String
    public let installed: Bool
    public let protected: Bool
    public let ignored: Bool?
    public let binaryPath: String?
    public let configDir: String?
    public let detail: String?

    public var id: String { harness }

    public var isIgnored: Bool { ignored ?? false }

    public var needsAttention: Bool {
        installed && !protected && !isIgnored
    }

    public init(
        harness: String,
        installed: Bool,
        protected: Bool,
        ignored: Bool? = nil,
        binaryPath: String? = nil,
        configDir: String? = nil,
        detail: String? = nil
    ) {
        self.harness = harness
        self.installed = installed
        self.protected = protected
        self.ignored = ignored
        self.binaryPath = binaryPath
        self.configDir = configDir
        self.detail = detail
    }
}

// MARK: - ui.sock NDJSON IPC Envelopes

public struct UIInboundMessage: Codable, Sendable {
    public let type: String
    public let globalMode: String?
    public let globalBypassExpiresAt: String?
    public let defaultProjectMode: String?
    public let bypassDefaultMinutes: Int?
    public let activeListeners: [String]?
    public let harnesses: [HarnessCoverageModel]?
    public let pendingApproval: PendingApprovalModel?
    public let pendingProposalCount: Int?
    public let recentBlockedCount: Int?
    public let persistentRules: [PolicyRulePayload]?
    public let ephemeralRules: [PolicyRulePayload]?
    public let projects: [ProjectProfileModel]?
    public let activeTaps: [HardwareTapEventModel]?

    // Event-specific fields
    public let event: HardwareTapEventModel?
    public let tapId: String?
    public let allowed: Bool?
    public let pendingCount: Int?
    public let resolvedBy: String?
    public let error: String?

    // Flattened fields when `approval_requested` is decoded directly
    public let requestId: String?
    public let kind: String?
    public let expiresAt: String?
    public let remainingSeconds: Int?
    public let harness: String?
    public let sessionKey: String?
    public let sessionDisplayName: String?
    public let conversationId: String?
    public let workspacePath: String?
    public let pid: Int?
    public let binary: String?
    public let argv: [String]?
    public let scheme: String?
    public let method: String?
    public let methods: [String]?
    public let host: String?
    public let hosts: [String]?
    public let port: Int?
    public let path: String?
    public let toolName: String?
    public let summary: String?
    public let rationale: String?
    public let gitContext: String?
    public let redactedHeaders: [String: [String]]?

    public func asApprovalRequested() -> PendingApprovalModel? {
        if let nested = pendingApproval {
            return nested
        }
        guard let reqId = requestId else {
            return nil
        }
        return PendingApprovalModel(
            requestId: reqId,
            kind: kind ?? "http_request",
            expiresAt: expiresAt,
            remainingSeconds: remainingSeconds,
            harness: harness ?? "agy",
            sessionKey: sessionKey ?? "agy:unknown",
            sessionDisplayName: sessionDisplayName,
            conversationId: conversationId,
            workspacePath: workspacePath,
            pid: pid,
            binary: binary,
            argv: argv,
            scheme: scheme ?? "https",
            method: method ?? "GET",
            methods: methods,
            host: host,
            hosts: hosts,
            port: port ?? 443,
            path: path ?? "/",
            toolName: toolName,
            summary: summary,
            rationale: rationale,
            gitContext: gitContext,
            redactedHeaders: redactedHeaders
        )
    }
}

public struct UIOutboundCommand: Codable, Sendable {
    public var type: String
    public var mode: String?
    public var bypassMinutes: Int?
    public var harness: String?
    public var ignored: Bool?
    public var requestId: String?
    public var action: String?
    public var rule: CustomRulePayload?
    public var proposalId: String?
    public var approve: Bool?
    public var sessionKey: String?
    public var conversationId: String?
    public var customLabel: String?
    public var ruleId: String?
    public var workspacePath: String?
    public var grantId: String?
    public var lifetime: String?
    public var credBinding: CredentialBindingModel?
    public var dotenvGrant: DotenvFileGrantModel?

    public init(
        type: String,
        mode: String? = nil,
        bypassMinutes: Int? = nil,
        harness: String? = nil,
        ignored: Bool? = nil,
        requestId: String? = nil,
        action: String? = nil,
        rule: CustomRulePayload? = nil,
        proposalId: String? = nil,
        approve: Bool? = nil,
        sessionKey: String? = nil,
        conversationId: String? = nil,
        customLabel: String? = nil,
        ruleId: String? = nil,
        workspacePath: String? = nil,
        grantId: String? = nil,
        lifetime: String? = nil,
        credBinding: CredentialBindingModel? = nil,
        dotenvGrant: DotenvFileGrantModel? = nil
    ) {
        self.type = type
        self.mode = mode
        self.bypassMinutes = bypassMinutes
        self.harness = harness
        self.ignored = ignored
        self.requestId = requestId
        self.action = action
        self.rule = rule
        self.proposalId = proposalId
        self.approve = approve
        self.sessionKey = sessionKey
        self.conversationId = conversationId
        self.customLabel = customLabel
        self.ruleId = ruleId
        self.workspacePath = workspacePath
        self.grantId = grantId
        self.lifetime = lifetime
        self.credBinding = credBinding
        self.dotenvGrant = dotenvGrant
    }
}
