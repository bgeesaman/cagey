import AppKit
import ApplicationServices
import Darwin
import Foundation
import SQLite3
import SwiftUI

public struct CageyPaths: Sendable {
    public let root: String
    public let uiSockPath: String
    public let dbPath: String

    public init(root: String, uiSockPath: String, dbPath: String) {
        self.root = root
        self.uiSockPath = uiSockPath
        self.dbPath = dbPath
    }

    public static func resolve() -> CageyPaths {
        let env = ProcessInfo.processInfo.environment["CAGEY_HOME"] ?? ""
        let root: String
        if !env.isEmpty {
            root = (env as NSString).standardizingPath
        } else {
            let home = FileManager.default.homeDirectoryForCurrentUser.path
            root = (home as NSString).appendingPathComponent(".config/cagey")
        }
        let priv = (root as NSString).appendingPathComponent("private")
        return CageyPaths(
            root: root,
            uiSockPath: (priv as NSString).appendingPathComponent("ui.sock"),
            dbPath: (priv as NSString).appendingPathComponent("traffic.db")
        )
    }
}

@MainActor
public final class AppState: ObservableObject {
    public static let bypassPresetMinutes: [Int] = [5, 15, 30, 60, 120]

    @Published public var ipcConnected: Bool = false
    @Published public var globalMode: String = "active"
    @Published public var globalBypassExpiresAt: String? = nil
    @Published public var defaultProjectMode: String = "steady"
    @Published public var bypassDefaultMinutes: Int = 5
    @Published public var activeListeners: [String] = []
    @Published public var pendingApproval: PendingApprovalModel? = nil
    @Published public var activeTaps: [HardwareTapEventModel] = []
    @Published public var pendingProposalCount: Int = 0
    @Published public var recentBlockedCount: Int = 0
    @Published public var selectedInspectorTab: InspectorTab = .traffic

    @Published public var sessions: [SessionRow] = []
    @Published public var requests: [RequestRow] = []
    @Published public var toolCalls: [ToolCallRow] = []
    @Published public var sshEvents: [SSHEventRow] = []
    @Published public var securityAlerts: [SecurityAlertRow] = []
    @Published public var timelineRows: [TimelineRow] = []
    @Published public var proposals: [RuleProposalRow] = []
    @Published public var activeRules: [ActiveRuleRow] = []
    @Published public var projects: [ProjectProfileModel] = []
    @Published public var harnesses: [HarnessCoverageModel] = []
    @Published public var recentBlockedHosts: [BlockedHostStat] = []
    @Published public var focusedTrustWorkspacePath: String? = nil
    @Published public var focusedTrustGrantID: String? = nil

    public let paths: CageyPaths
    public let sqliteReader: SQLiteReader
    private var ipcClient: IPCClient?
    public var onMenuNeedsUpdate: (() -> Void)?
    public var onApprovalStateChanged: (() -> Void)?
    public var onHardwareTapStateChanged: (() -> Void)?

    private var currentSessionFilter: String? = nil
    private var currentSearchQuery: String = ""
    private var currentMethodFilter: String = "ALL"
    private var currentDecisionFilter: String = "ALL"
    private var refreshGeneration: UInt64 = 0

    public init(paths: CageyPaths) {
        self.paths = paths
        self.sqliteReader = SQLiteReader(dbPath: paths.dbPath)
    }

    public static func cleanWorkspacePath(_ raw: String?) -> String {
        guard let s = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !s.isEmpty else {
            return ""
        }
        let std = (s as NSString).standardizingPath
        if std.count > 1 && std.hasSuffix("/") {
            return String(std.dropLast())
        }
        return std
    }

    public static func formatCountdown(_ isoString: String?) -> String? {
        guard let exp = isoString, !exp.isEmpty,
              let d = ISO8601DateFormatter.cageyFlexible(exp) else {
            return nil
        }
        let rem = max(0, Int(d.timeIntervalSinceNow))
        return String(format: "%d:%02d", rem / 60, rem % 60)
    }

    public var hasAnyActiveBypass: Bool {
        if globalMode == "bypass" { return true }
        return projects.contains { $0.resolvedProjectMode == "bypass" }
    }

    public var unprotectedHarnesses: [HarnessCoverageModel] {
        harnesses.filter { $0.needsAttention }
    }

    public var globalModeBadgeText: String {
        switch globalMode {
        case "lockdown":
            return "Lockdown (Block All)"
        case "bypass":
            if let cd = Self.formatCountdown(globalBypassExpiresAt) {
                return "Bypass (\(cd))"
            }
            return "Bypass"
        default:
            return "Active"
        }
    }

    public var knownWorkspaces: [String] {
        var seen: Set<String> = []
        var list: [String] = []
        for s in sessions {
            let cp = Self.cleanWorkspacePath(s.workspacePath)
            if !cp.isEmpty && !seen.contains(cp) {
                seen.insert(cp)
                list.append(cp)
            }
        }
        for p in projects {
            let cp = Self.cleanWorkspacePath(p.workspacePath)
            if !cp.isEmpty && !seen.contains(cp) {
                seen.insert(cp)
                list.append(cp)
            }
        }
        return list
    }

    public func projectModeStatus(for workspacePath: String) -> (mode: String, bypassExpiresAt: String?, lockedByParent: String?) {
        let ws = Self.cleanWorkspacePath(workspacePath)
        guard !ws.isEmpty else {
            return (defaultProjectMode, nil, nil)
        }
        let ancestors = projects
            .filter { p in
                let ap = Self.cleanWorkspacePath(p.workspacePath)
                return !ap.isEmpty && ap != ws && ws.hasPrefix(ap + "/")
            }
            .sorted { $0.workspacePath.count > $1.workspacePath.count }

        for anc in ancestors {
            if (anc.mode ?? "").lowercased() == "lockdown" || anc.resolvedProjectMode == "lockdown" {
                return ("lockdown", nil, anc.workspacePath)
            }
        }
        if let exact = projects.first(where: { Self.cleanWorkspacePath($0.workspacePath) == ws }) {
            let m = exact.resolvedProjectMode
            return (m, exact.bypassExpiresAt, nil)
        }
        if let nearest = ancestors.first {
            return (nearest.resolvedProjectMode, nearest.bypassExpiresAt, nil)
        }
        return (defaultProjectMode, nil, nil)
    }

    public func projectModeBadgeText(for workspacePath: String) -> String {
        let st = projectModeStatus(for: workspacePath)
        switch st.mode {
        case "learning":
            return "Learning"
        case "lockdown":
            return "Lockdown"
        case "bypass":
            if let cd = Self.formatCountdown(st.bypassExpiresAt) {
                return "Bypass (\(cd))"
            }
            return "Bypass"
        default:
            return "Steady"
        }
    }

    public func startIPC() {
        let client = IPCClient(
            sockPath: paths.uiSockPath,
            onConnectionChanged: { [weak self] connected in
                Task { @MainActor in
                    self?.ipcConnected = connected
                    self?.onMenuNeedsUpdate?()
                }
            },
            onMessage: { [weak self] msg in
                Task { @MainActor in
                    self?.handleInbound(msg)
                }
            }
        )
        self.ipcClient = client
        client.start()
    }

    public func stopIPC() {
        ipcClient?.stop()
    }

    public func handleInbound(_ msg: UIInboundMessage) {
        switch msg.type {
        case "state_snapshot":
            if let gm = msg.globalMode, !gm.isEmpty { self.globalMode = gm }
            self.globalBypassExpiresAt = msg.globalBypassExpiresAt
            if let dpm = msg.defaultProjectMode, !dpm.isEmpty { self.defaultProjectMode = dpm }
            if let bdm = msg.bypassDefaultMinutes, bdm > 0 { self.bypassDefaultMinutes = min(120, max(1, bdm)) }
            if let ls = msg.activeListeners { self.activeListeners = ls }
            self.pendingApproval = msg.pendingApproval
            if let taps = msg.activeTaps {
                self.activeTaps = taps
                onHardwareTapStateChanged?()
            }
            if let pc = msg.pendingProposalCount { self.pendingProposalCount = pc }
            if let bc = msg.recentBlockedCount { self.recentBlockedCount = bc }
            if let projs = msg.projects {
                self.projects = projs
            }
            if let hs = msg.harnesses {
                self.harnesses = hs
            }
            if msg.persistentRules != nil || msg.ephemeralRules != nil {
                var combined: [ActiveRuleRow] = []
                for r in (msg.ephemeralRules ?? []) {
                    combined.append(ActiveRuleRow(rule: r, isEphemeral: true))
                }
                for r in (msg.persistentRules ?? []) {
                    combined.append(ActiveRuleRow(rule: r, isEphemeral: false))
                }
                self.activeRules = combined
            }
            onApprovalStateChanged?()
            onMenuNeedsUpdate?()
            refreshCurrentView()

        case "approval_requested":
            if let model = msg.asApprovalRequested() {
                self.pendingApproval = model
                onApprovalStateChanged?()
                onMenuNeedsUpdate?()
            }

        case "approval_dismissed":
            if self.pendingApproval?.requestId == msg.requestId || msg.requestId == nil {
                self.pendingApproval = nil
                onApprovalStateChanged?()
                onMenuNeedsUpdate?()
            }

        case "hardware_tap_pending":
            if let ev = msg.event {
                self.activeTaps.removeAll { $0.tapId == ev.tapId }
                self.activeTaps.insert(ev, at: 0)
                onHardwareTapStateChanged?()
                onMenuNeedsUpdate?()
            }

        case "hardware_tap_completed":
            if let tid = msg.tapId {
                self.activeTaps.removeAll { $0.tapId == tid }
            } else {
                self.activeTaps.removeAll()
            }
            onHardwareTapStateChanged?()
            onMenuNeedsUpdate?()
            refreshCurrentView()

        case "security_alert":
            refreshCurrentView()

        case "proposals_updated":
            if let cnt = msg.pendingCount {
                self.pendingProposalCount = cnt
            }
            self.proposals = sqliteReader.fetchRuleProposals()
            onMenuNeedsUpdate?()

        default:
            break
        }
    }

    public func setGlobalMode(_ newMode: String) {
        ipcClient?.send(UIOutboundCommand(type: "set_global_mode", mode: newMode))
    }

    public func setGlobalBypass(minutes: Int) {
        let clamped = min(120, max(1, minutes))
        ipcClient?.send(UIOutboundCommand(type: "set_global_mode", mode: "bypass", bypassMinutes: clamped))
    }

    public func setProjectMode(workspacePath: String, mode: String) {
        let ws = Self.cleanWorkspacePath(workspacePath)
        guard !ws.isEmpty else { return }
        ipcClient?.send(UIOutboundCommand(type: "set_project_mode", mode: mode, workspacePath: ws))
    }

    public func setProjectBypass(workspacePath: String, minutes: Int) {
        let ws = Self.cleanWorkspacePath(workspacePath)
        guard !ws.isEmpty else { return }
        let clamped = min(120, max(1, minutes))
        ipcClient?.send(UIOutboundCommand(type: "set_project_mode", mode: "bypass", bypassMinutes: clamped, workspacePath: ws))
    }

    public func endProjectBypass(workspacePath: String) {
        let ws = Self.cleanWorkspacePath(workspacePath)
        guard !ws.isEmpty else { return }
        ipcClient?.send(UIOutboundCommand(type: "set_project_mode", mode: "end_bypass", workspacePath: ws))
    }

    public func protectHarness(_ harnessName: String) {
        let h = harnessName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !h.isEmpty else { return }
        ipcClient?.send(UIOutboundCommand(type: "protect_harness", harness: h))
    }

    public func setHarnessIgnored(_ harnessName: String, ignored: Bool) {
        let h = harnessName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !h.isEmpty else { return }
        ipcClient?.send(UIOutboundCommand(type: "ignore_harness", harness: h, ignored: ignored))
    }

    public func resolvePending(action: String, customRule: CustomRulePayload?) {
        guard let reqId = pendingApproval?.requestId else { return }
        ipcClient?.send(UIOutboundCommand(
            type: "resolve_approval",
            requestId: reqId,
            action: action,
            rule: customRule
        ))
        self.pendingApproval = nil
        onApprovalStateChanged?()
        onMenuNeedsUpdate?()
    }

    public func reviewProposal(proposalId: String, approve: Bool) {
        ipcClient?.send(UIOutboundCommand(
            type: "review_proposal",
            proposalId: proposalId,
            approve: approve
        ))
    }

    public func addRule(_ rule: CustomRulePayload, workspacePath: String? = nil, sessionKey: String? = nil) {
        ipcClient?.send(UIOutboundCommand(
            type: "add_rule",
            rule: rule,
            sessionKey: sessionKey,
            workspacePath: workspacePath
        ))
    }

    public func removeRule(ruleId: String) {
        ipcClient?.send(UIOutboundCommand(
            type: "remove_rule",
            ruleId: ruleId
        ))
    }

    /// Looks up the exact PolicyRulePayload that decided a logged RequestRow (by matchedRuleId or decisionSource).
    public func findMatchedRule(for rq: RequestRow) -> ActiveRuleRow? {
        var candidateID = (rq.matchedRuleId ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        if candidateID.isEmpty {
            if rq.decisionSource.hasPrefix("project:") {
                candidateID = String(rq.decisionSource.dropFirst("project:".count))
            } else if rq.decisionSource.hasPrefix("rule:") {
                candidateID = String(rq.decisionSource.dropFirst("rule:".count))
            }
        }
        guard !candidateID.isEmpty else { return nil }

        if let active = activeRules.first(where: { $0.rule.id == candidateID }) {
            return active
        }
        for proj in projects {
            if let netRule = (proj.networkRules ?? []).first(where: { $0.id == candidateID }) {
                return ActiveRuleRow(rule: netRule, isEphemeral: false)
            }
        }
        return nil
    }

    /// Evaluates currently active rules to check whether a previously blocked RequestRow is now allowed for next time.
    public func findCurrentlyAllowingRule(for rq: RequestRow) -> ActiveRuleRow? {
        var candidates = activeRules
        if candidates.isEmpty {
            for proj in projects {
                for nr in (proj.networkRules ?? []) {
                    candidates.append(ActiveRuleRow(rule: nr, isEphemeral: false))
                }
            }
        }
        // Check ephemeral & workspace rules first, then harness/global
        let ordered = candidates.sorted { lhs, rhs in
            Self.scopePriority(lhs.rule.scope.type, isEph: lhs.isEphemeral) > Self.scopePriority(rhs.rule.scope.type, isEph: rhs.isEphemeral)
        }
        var bestAllow: ActiveRuleRow? = nil
        for row in ordered {
            guard Self.ruleMatchesRequest(row.rule, rq: rq) else { continue }
            if row.rule.action.lowercased() == "deny" {
                return nil
            }
            if row.rule.action.lowercased() == "allow" || row.rule.action.lowercased() == "passthrough" {
                bestAllow = row
                break
            }
        }
        return bestAllow
    }

    private static func scopePriority(_ scopeType: String, isEph: Bool) -> Int {
        switch scopeType.lowercased() {
        case "once": return 5
        case "session": return 4
        case "workspace": return 3
        case "harness": return 2
        default: return isEph ? 4 : 1
        }
    }

    private static func ruleMatchesRequest(_ rule: PolicyRulePayload, rq: RequestRow) -> Bool {
        // 1. Scope match
        let st = rule.scope.type.lowercased()
        let rqWS = cleanWorkspacePath(rq.workspacePath ?? rq.cwd)
        let ruleWS = cleanWorkspacePath(rule.scope.workspace)
        switch st {
        case "global", "":
            break
        case "harness":
            guard let rh = rule.scope.harness, rh.lowercased() == rq.harness.lowercased() else { return false }
        case "workspace":
            guard !ruleWS.isEmpty, !rqWS.isEmpty else { return false }
            guard rqWS == ruleWS || rqWS.hasPrefix(ruleWS + "/") else { return false }
        case "session", "once":
            if let sk = rule.scope.sessionKey?.trimmingCharacters(in: .whitespacesAndNewlines), !sk.isEmpty {
                guard sk == rq.sessionKey else { return false }
            } else {
                let wsMatch = (!ruleWS.isEmpty && !rqWS.isEmpty && (rqWS == ruleWS || rqWS.hasPrefix(ruleWS + "/")))
                guard wsMatch else { return false }
            }
        default:
            return false
        }

        // 2. Host & Port match
        let ruleHost = rule.match.host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let reqHost = rq.host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if !ruleHost.isEmpty && ruleHost != "*" {
            if ruleHost.hasPrefix("*.") {
                let suffix = String(ruleHost.dropFirst(2))
                guard reqHost == suffix || reqHost.hasSuffix("." + suffix) else { return false }
            } else {
                guard reqHost == ruleHost else { return false }
            }
        }
        if let rp = rule.match.port, rp > 0, rp != rq.port {
            return false
        }

        // 3. HTTP Method match (empty/nil methods => ANY method; CONNECT stage-1 matches host-level rules)
        if rq.method.uppercased() != "CONNECT",
           let ms = rule.match.methods, !ms.isEmpty {
            let upper = Set(ms.map { $0.uppercased() })
            guard upper.contains(rq.method.uppercased()) else { return false }
        }

        // 4. Path glob match
        let rulePath = (rule.match.path ?? "/**").trimmingCharacters(in: .whitespacesAndNewlines)
        if !rulePath.isEmpty && rulePath != "/**" && rq.method.uppercased() != "CONNECT" {
            var targetPath = rq.path.isEmpty ? "/" : rq.path
            if !rulePath.contains("?"), let qIdx = targetPath.firstIndex(of: "?") {
                let stripped = String(targetPath[..<qIdx])
                targetPath = stripped.isEmpty ? "/" : stripped
            }
            if rulePath.hasSuffix("/**") {
                let prefix = String(rulePath.dropLast(3))
                guard targetPath == prefix || targetPath.hasPrefix(prefix + "/") else { return false }
            } else if !rulePath.contains("*") {
                guard targetPath == rulePath else { return false }
            }
        }
        return true
    }

    public func revokeProjectGrant(workspacePath: String, grantId: String) {
        ipcClient?.send(UIOutboundCommand(
            type: "revoke_project_grant",
            workspacePath: workspacePath,
            grantId: grantId
        ))
    }

    public func setHostCommandLifetime(workspacePath: String, grantId: String, lifetime: String) {
        ipcClient?.send(UIOutboundCommand(
            type: "set_host_cmd_lifetime",
            workspacePath: workspacePath,
            grantId: grantId,
            lifetime: lifetime
        ))
    }

    public func resetProjectTrust(workspacePath: String) {
        ipcClient?.send(UIOutboundCommand(
            type: "reset_project_trust",
            workspacePath: workspacePath
        ))
    }

    public func bindProjectCredential(workspacePath: String, binding: CredentialBindingModel) {
        ipcClient?.send(UIOutboundCommand(
            type: "bind_project_cred",
            workspacePath: workspacePath,
            credBinding: binding
        ))
    }

    public func setSessionLabel(sessionKey: String, label: String) {
        ipcClient?.send(UIOutboundCommand(
            type: "set_session_label",
            sessionKey: sessionKey,
            customLabel: label
        ))
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) { [weak self] in
            self?.refreshCurrentView()
        }
    }

    public func refreshCurrentView() {
        runSQLiteRefresh(
            sessionKey: currentSessionFilter,
            searchQuery: currentSearchQuery,
            methodFilter: currentMethodFilter,
            decisionFilter: currentDecisionFilter
        )
    }

    public func refreshSQLiteData(
        sessionKey: String? = nil,
        searchQuery: String = "",
        methodFilter: String = "ALL",
        decisionFilter: String = "ALL"
    ) {
        self.currentSessionFilter = sessionKey
        self.currentSearchQuery = searchQuery
        self.currentMethodFilter = methodFilter
        self.currentDecisionFilter = decisionFilter
        runSQLiteRefresh(
            sessionKey: sessionKey,
            searchQuery: searchQuery,
            methodFilter: methodFilter,
            decisionFilter: decisionFilter
        )
    }

    private func runSQLiteRefresh(
        sessionKey: String?,
        searchQuery: String,
        methodFilter: String,
        decisionFilter: String
    ) {
        self.refreshGeneration &+= 1
        let gen = self.refreshGeneration
        let reader = self.sqliteReader
        let sk = sessionKey
        let sq = searchQuery
        let mf = methodFilter
        let df = decisionFilter

        Task.detached(priority: .userInitiated) {
            let sess = reader.fetchSessions()
            let reqs = reader.fetchRequests(sessionKey: sk, searchQuery: sq, methodFilter: mf, decisionFilter: df)
            let tcs = reader.fetchToolCalls(sessionKey: sk, searchQuery: sq, decisionFilter: df)
            let sshs = reader.fetchSSHEvents(sessionKey: sk, searchQuery: sq, decisionFilter: df)
            let alerts = reader.fetchSecurityAlerts(sessionKey: nil, searchQuery: "")
            let tl = reader.fetchTimeline(sessionKey: sk, searchQuery: sq, methodFilter: mf, decisionFilter: df)
            let props = reader.fetchRuleProposals()
            let blocked = reader.fetchRecentBlockedHosts()

            await MainActor.run { [weak self] in
                guard let self = self, self.refreshGeneration == gen else { return }
                self.sessions = sess
                self.requests = reqs
                self.toolCalls = tcs
                self.sshEvents = sshs
                self.securityAlerts = alerts
                self.timelineRows = tl
                self.proposals = props
                self.recentBlockedHosts = blocked
                self.onMenuNeedsUpdate?()
            }
        }
    }
}

@MainActor
public final class AppDelegate: NSObject, NSApplicationDelegate {
    private var statusItem: NSStatusItem?
    private var inspectorWindow: NSWindow?
    private var approvalController: ApprovalPanelController?
    private var tapHUDController: HardwareTapHUDController?
    private var pollTimer: Timer?
    private let state: AppState

    public override init() {
        self.state = AppState(paths: CageyPaths.resolve())
        super.init()
    }

    public func applicationDidFinishLaunching(_ notification: Notification) {
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        self.statusItem = item
        self.approvalController = ApprovalPanelController(appState: state)
        self.tapHUDController = HardwareTapHUDController(appState: state)

        state.onMenuNeedsUpdate = { [weak self] in
            self?.rebuildMenu()
        }
        state.onApprovalStateChanged = { [weak self] in
            self?.approvalController?.syncVisibility()
        }
        state.onHardwareTapStateChanged = { [weak self] in
            self?.tapHUDController?.syncVisibility()
        }

        state.refreshCurrentView()
        state.startIPC()
        rebuildMenu()

        pollTimer = Timer.scheduledTimer(withTimeInterval: 2.0, repeats: true) { [weak self] _ in
            Task { @MainActor in
                guard let self = self else { return }
                if self.inspectorWindow?.isVisible == true || self.state.hasAnyActiveBypass {
                    self.state.refreshCurrentView()
                    self.rebuildMenu()
                }
            }
        }
    }

    public func applicationWillTerminate(_ notification: Notification) {
        pollTimer?.invalidate()
        state.stopIPC()
    }

    private func rebuildMenu() {
        guard let item = statusItem else { return }

        if let btn = item.button {
            let symbolName: String
            if !state.activeTaps.isEmpty {
                symbolName = "key.radiowaves.forward.fill"
            } else if state.pendingApproval != nil {
                symbolName = "bell.badge.fill"
            } else {
                switch state.globalMode {
                case "lockdown":
                    symbolName = "xmark.shield.fill"
                case "bypass":
                    symbolName = "exclamationmark.shield"
                default:
                    symbolName = "bolt.shield.fill"
                }
            }
            let icon = NSImage(systemSymbolName: symbolName, accessibilityDescription: "cagey")
            icon?.isTemplate = true
            btn.image = icon
            let badgeTotal = (state.pendingApproval != nil ? 1 : 0) + state.pendingProposalCount + state.activeTaps.count
            btn.title = badgeTotal > 0 ? " \(badgeTotal)" : ""
        }

        let menu = NSMenu()

        let inspectorItem = NSMenuItem(title: "Open Inspector...", action: #selector(openInspectorTraffic), keyEquivalent: "i")
        inspectorItem.target = self
        menu.addItem(inspectorItem)

        if state.pendingProposalCount > 0 {
            let proposalsItem = NSMenuItem(
                title: "Pending Rule Proposals (\(state.pendingProposalCount))...",
                action: #selector(openInspectorProposals),
                keyEquivalent: "p"
            )
            proposalsItem.target = self
            menu.addItem(proposalsItem)
        }

        if !state.ipcConnected {
            let offlineItem = NSMenuItem(title: "⚠️ Daemon Offline", action: nil, keyEquivalent: "")
            offlineItem.isEnabled = false
            menu.addItem(offlineItem)
        }

        if let tap = state.activeTaps.first {
            let tapItem = NSMenuItem(title: "🔑 \(tap.message)", action: nil, keyEquivalent: "")
            tapItem.isEnabled = false
            menu.addItem(tapItem)
        }

        for h in state.unprotectedHarnesses {
            let warnItem = NSMenuItem(
                title: "⚠️ \(h.harness) not protected — Enable cagey",
                action: #selector(selectProtectHarnessItem(_:)),
                keyEquivalent: ""
            )
            warnItem.target = self
            warnItem.representedObject = h.harness
            menu.addItem(warnItem)
        }

        menu.addItem(.separator())

        let globalHdr = NSMenuItem(title: "Global Proxy", action: nil, keyEquivalent: "")
        globalHdr.isEnabled = false
        menu.addItem(globalHdr)

        addGlobalModeItem(to: menu, title: "Active", modeValue: "active", current: state.globalMode == "active")
        addGlobalModeItem(to: menu, title: "Lockdown (Block All)", modeValue: "lockdown", current: state.globalMode == "lockdown")

        let globalBypassRoot = NSMenuItem(title: state.globalMode == "bypass" ? "Bypass (\(state.globalModeBadgeText))" : "Bypass (Allow All)", action: nil, keyEquivalent: "")
        globalBypassRoot.state = state.globalMode == "bypass" ? .on : .off
        let globalBypassMenu = NSMenu()
        if state.globalMode == "bypass" {
            let endItem = NSMenuItem(title: "End Global Bypass Now", action: #selector(selectGlobalModeItem(_:)), keyEquivalent: "")
            endItem.target = self
            endItem.representedObject = "active"
            globalBypassMenu.addItem(endItem)
            globalBypassMenu.addItem(.separator())
        }
        for mins in AppState.bypassPresetMinutes {
            let suffix = (mins == state.bypassDefaultMinutes) ? " (Default)" : ""
            let bi = NSMenuItem(title: "\(mins) minutes\(suffix)", action: #selector(selectGlobalBypassItem(_:)), keyEquivalent: "")
            bi.target = self
            bi.representedObject = mins
            globalBypassMenu.addItem(bi)
        }
        globalBypassRoot.submenu = globalBypassMenu
        menu.addItem(globalBypassRoot)

        menu.addItem(.separator())

        let projectsRoot = NSMenuItem(title: "Projects", action: nil, keyEquivalent: "")
        let projectsMenu = NSMenu()
        let workspaces = state.knownWorkspaces
        if workspaces.isEmpty {
            let emptyItem = NSMenuItem(title: "No Active Projects", action: nil, keyEquivalent: "")
            emptyItem.isEnabled = false
            projectsMenu.addItem(emptyItem)
        } else {
            for ws in workspaces {
                let repoName = (ws as NSString).lastPathComponent
                let badge = state.projectModeBadgeText(for: ws)
                let st = state.projectModeStatus(for: ws)
                let projRoot = NSMenuItem(title: "\(repoName) — \(badge)", action: nil, keyEquivalent: "")
                let sub = NSMenu()

                let pathHdr = NSMenuItem(title: MacFormat.tildePath(ws), action: nil, keyEquivalent: "")
                pathHdr.isEnabled = false
                sub.addItem(pathHdr)
                if let lockedBy = st.lockedByParent {
                    let lockNote = NSMenuItem(title: "Locked by parent \((lockedBy as NSString).lastPathComponent)", action: nil, keyEquivalent: "")
                    lockNote.isEnabled = false
                    sub.addItem(lockNote)
                }
                sub.addItem(.separator())

                addProjectModeItem(to: sub, title: "Steady (Block Unlisted)", workspacePath: ws, modeValue: "steady", current: st.mode == "steady", enabled: st.lockedByParent == nil)
                addProjectModeItem(to: sub, title: "Learning (Ask on Unlisted)", workspacePath: ws, modeValue: "learning", current: st.mode == "learning", enabled: st.lockedByParent == nil)
                addProjectModeItem(to: sub, title: "Lockdown (Block Project)", workspacePath: ws, modeValue: "lockdown", current: st.mode == "lockdown", enabled: true)

                let pBypassRoot = NSMenuItem(title: st.mode == "bypass" ? "Bypass (\(badge))" : "Bypass (Allow All)", action: nil, keyEquivalent: "")
                pBypassRoot.state = st.mode == "bypass" ? .on : .off
                pBypassRoot.isEnabled = (st.lockedByParent == nil)
                let pBypassMenu = NSMenu()
                if st.mode == "bypass" {
                    let endP = NSMenuItem(title: "End Project Bypass Now", action: #selector(selectEndProjectBypassItem(_:)), keyEquivalent: "")
                    endP.target = self
                    endP.representedObject = ws
                    pBypassMenu.addItem(endP)
                    pBypassMenu.addItem(.separator())
                }
                for mins in AppState.bypassPresetMinutes {
                    let suffix = (mins == state.bypassDefaultMinutes) ? " (Default)" : ""
                    let pbi = NSMenuItem(title: "\(mins) minutes\(suffix)", action: #selector(selectProjectBypassItem(_:)), keyEquivalent: "")
                    pbi.target = self
                    pbi.representedObject = [ws, "\(mins)"]
                    pBypassMenu.addItem(pbi)
                }
                pBypassRoot.submenu = pBypassMenu
                sub.addItem(pBypassRoot)

                projRoot.submenu = sub
                projectsMenu.addItem(projRoot)
            }
        }
        projectsRoot.submenu = projectsMenu
        menu.addItem(projectsRoot)

        let installedAgents = state.harnesses.filter { $0.installed }
        if !installedAgents.isEmpty {
            let unprotCount = state.unprotectedHarnesses.count
            let agentsTitle = unprotCount > 0 ? "Agents (\(unprotCount) Unprotected)" : "Agents"
            let agentsRoot = NSMenuItem(title: agentsTitle, action: nil, keyEquivalent: "")
            let agentsMenu = NSMenu()

            for h in installedAgents {
                if h.protected {
                    let okItem = NSMenuItem(title: "\(h.harness) — Protected", action: nil, keyEquivalent: "")
                    okItem.state = .on
                    okItem.isEnabled = false
                    agentsMenu.addItem(okItem)
                } else {
                    let statusLabel = h.isIgnored ? "Ignored" : "Not Protected"
                    let hRoot = NSMenuItem(title: "\(h.harness) — \(statusLabel)", action: nil, keyEquivalent: "")
                    let hSub = NSMenu()

                    if let det = h.detail, !det.isEmpty {
                        let detItem = NSMenuItem(title: det, action: nil, keyEquivalent: "")
                        detItem.isEnabled = false
                        hSub.addItem(detItem)
                        hSub.addItem(.separator())
                    }

                    let enableItem = NSMenuItem(
                        title: "Protect \(h.harness) Now",
                        action: #selector(selectProtectHarnessItem(_:)),
                        keyEquivalent: ""
                    )
                    enableItem.target = self
                    enableItem.representedObject = h.harness
                    hSub.addItem(enableItem)

                    let igItem = NSMenuItem(
                        title: h.isIgnored ? "Stop Ignoring \(h.harness)" : "Ignore \(h.harness)",
                        action: #selector(selectToggleIgnoreHarnessItem(_:)),
                        keyEquivalent: ""
                    )
                    igItem.target = self
                    igItem.representedObject = [h.harness, h.isIgnored ? "false" : "true"]
                    hSub.addItem(igItem)

                    hRoot.submenu = hSub
                    agentsMenu.addItem(hRoot)
                }
            }
            agentsRoot.submenu = agentsMenu
            menu.addItem(agentsRoot)
        }

        menu.addItem(.separator())
        let quitItem = NSMenuItem(title: "Quit cagey (UI)", action: #selector(quitApp), keyEquivalent: "q")
        quitItem.target = self
        menu.addItem(quitItem)

        item.menu = menu
    }

    private func addGlobalModeItem(to menu: NSMenu, title: String, modeValue: String, current: Bool) {
        let mi = NSMenuItem(title: title, action: #selector(selectGlobalModeItem(_:)), keyEquivalent: "")
        mi.target = self
        mi.representedObject = modeValue
        mi.state = current ? .on : .off
        menu.addItem(mi)
    }

    @objc private func selectGlobalModeItem(_ sender: NSMenuItem) {
        guard let m = sender.representedObject as? String else { return }
        state.setGlobalMode(m)
    }

    @objc private func selectGlobalBypassItem(_ sender: NSMenuItem) {
        guard let mins = sender.representedObject as? Int else { return }
        state.setGlobalBypass(minutes: mins)
    }

    private func addProjectModeItem(to menu: NSMenu, title: String, workspacePath: String, modeValue: String, current: Bool, enabled: Bool) {
        let mi = NSMenuItem(title: title, action: enabled ? #selector(selectProjectModeItem(_:)) : nil, keyEquivalent: "")
        mi.target = enabled ? self : nil
        mi.isEnabled = enabled
        mi.representedObject = [workspacePath, modeValue]
        mi.state = current ? .on : .off
        menu.addItem(mi)
    }

    @objc private func selectProjectModeItem(_ sender: NSMenuItem) {
        guard let pair = sender.representedObject as? [String], pair.count == 2 else { return }
        state.setProjectMode(workspacePath: pair[0], mode: pair[1])
    }

    @objc private func selectProjectBypassItem(_ sender: NSMenuItem) {
        guard let pair = sender.representedObject as? [String], pair.count == 2,
              let mins = Int(pair[1]) else { return }
        state.setProjectBypass(workspacePath: pair[0], minutes: mins)
    }

    @objc private func selectEndProjectBypassItem(_ sender: NSMenuItem) {
        guard let ws = sender.representedObject as? String else { return }
        state.endProjectBypass(workspacePath: ws)
    }

    @objc private func selectProtectHarnessItem(_ sender: NSMenuItem) {
        guard let h = sender.representedObject as? String else { return }
        state.protectHarness(h)
    }

    @objc private func selectToggleIgnoreHarnessItem(_ sender: NSMenuItem) {
        guard let pair = sender.representedObject as? [String], pair.count == 2 else { return }
        state.setHarnessIgnored(pair[0], ignored: pair[1] == "true")
    }

    @objc private func openInspectorTraffic() {
        state.selectedInspectorTab = .traffic
        showInspectorWindow()
    }

    @objc private func openInspectorProposals() {
        state.selectedInspectorTab = .proposals
        showInspectorWindow()
    }

    private func showInspectorWindow() {
        state.refreshCurrentView()
        if let win = inspectorWindow {
            win.makeKeyAndOrderFront(nil)
            NSApp.activate(ignoringOtherApps: true)
            return
        }
        let win = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 1260, height: 720),
            styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
            backing: .buffered,
            defer: false
        )
        win.appearance = NSAppearance(named: .darkAqua)
        win.backgroundColor = AGTheme.nsToolbarBg
        win.title = "cagey"
        win.titleVisibility = .hidden
        win.titlebarAppearsTransparent = true
        win.center()
        win.isReleasedWhenClosed = false
        win.contentView = NSHostingView(rootView: InspectorView(state: state))
        win.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        self.inspectorWindow = win
    }

    @objc private func quitApp() {
        NSApplication.shared.terminate(nil)
    }
}

// MARK: - Headless Self-Test Mode (`cagey-ui --self-test`)

enum SelfTestRunner {
    static func run() -> Int32 {
        let fm = FileManager.default
        let resolved = CageyPaths.resolve()
        let externalEnv = ProcessInfo.processInfo.environment["CAGEY_HOME"] ?? ""
        let effectiveExternalSock = IPCClient.effectiveUnixPath(for: resolved.uiSockPath)
        let useExternal = !externalEnv.isEmpty && fm.fileExists(atPath: effectiveExternalSock)

        var tempRoot: String? = nil
        var mockListenFD: Int32 = -1
        let testPaths: CageyPaths

        if useExternal {
            testPaths = resolved
        } else {
            let rawTmp = ProcessInfo.processInfo.environment["TMPDIR"] ?? NSTemporaryDirectory()
            let baseTmp = (rawTmp as NSString).standardizingPath
            let shortTmp = (baseTmp as NSString).appendingPathComponent("st-\(UUID().uuidString.prefix(6))")
            let priv = (shortTmp as NSString).appendingPathComponent("private")
            try? fm.createDirectory(atPath: priv, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            tempRoot = shortTmp
            testPaths = CageyPaths(
                root: shortTmp,
                uiSockPath: (priv as NSString).appendingPathComponent("ui.sock"),
                dbPath: (priv as NSString).appendingPathComponent("traffic.db")
            )
            guard seedFixtureDatabase(at: testPaths.dbPath) else {
                fputs("cagey-ui --self-test: failed to seed fixture SQLite database\n", stderr)
                cleanup(tempRoot: tempRoot, listenFD: mockListenFD)
                return 1
            }
            guard let lfd = startMockUISockServer(at: testPaths.uiSockPath) else {
                fputs("cagey-ui --self-test: failed to bind mock ui.sock\n", stderr)
                cleanup(tempRoot: tempRoot, listenFD: mockListenFD)
                return 1
            }
            mockListenFD = lfd
        }

        defer {
            cleanup(tempRoot: tempRoot, listenFD: mockListenFD)
        }

        // 1. Exercise SQLiteReader across all 6 tables & 5 harnesses
        let reader = SQLiteReader(dbPath: testPaths.dbPath)
        if fm.fileExists(atPath: testPaths.dbPath) {
            let sessions = reader.fetchSessions()
            let timeline = reader.fetchTimeline(sessionKey: nil)
            let proposals = reader.fetchRuleProposals()
            let sshEvents = reader.fetchSSHEvents(sessionKey: nil)
            let alerts = reader.fetchSecurityAlerts(sessionKey: nil)

            if !useExternal {
                // 5 active harness sessions + 0-entry session filtered out = 5 sessions
                if sessions.count != 5 {
                    fputs("cagey-ui --self-test: expected 5 active harness sessions (0-entry filtered out), got \(sessions.count)\n", stderr)
                    return 1
                }
                let harnesses = Set(sessions.map { $0.harness })
                for expected in ["agy", "claude", "codex", "omp", "pi"] where !harnesses.contains(expected) {
                    fputs("cagey-ui --self-test: missing harness \(expected) in sessions\n", stderr)
                    return 1
                }
                if timeline.isEmpty || proposals.isEmpty || sshEvents.isEmpty || alerts.isEmpty {
                    fputs("cagey-ui --self-test: unexpected empty timeline/proposals/ssh/alerts in fixture\n", stderr)
                    return 1
                }
                if !proposals.contains(where: { $0.isRemoval && $0.targetRuleId == "old-rule" }) {
                    fputs("cagey-ui --self-test: expected removal proposal in fixture\n", stderr)
                    return 1
                }
                let c1Reqs = reader.fetchRequests(sessionKey: "agy:conv:c1")
                let c2Reqs = reader.fetchRequests(sessionKey: "claude:conv:c2")
                if c1Reqs.count != 1 || c1Reqs[0].host != "storage.googleapis.com" || c2Reqs.count != 1 || c2Reqs[0].host != "s3.us-east-1.amazonaws.com" {
                    fputs("cagey-ui --self-test: session-scoped request filter failed\n", stderr)
                    return 1
                }
            }
        }

        // 2. Connect IPCClient to ui.sock and verify state_snapshot + 6-category project trust decoding
        let sema = DispatchSemaphore(value: 0)
        final class SnapshotBox: @unchecked Sendable {
            var received = false
            var globalMode = ""
            var projects: [ProjectProfileModel] = []
        }
        let box = SnapshotBox()

        let client = IPCClient(
            sockPath: testPaths.uiSockPath,
            onConnectionChanged: { _ in },
            onMessage: { msg in
                if msg.type == "state_snapshot" {
                    box.received = true
                    box.globalMode = msg.globalMode ?? ""
                    box.projects = msg.projects ?? []
                    sema.signal()
                }
            }
        )
        client.start()
        let waitRes = sema.wait(timeout: .now() + 2.5)
        client.stop()

        guard waitRes == .success && box.received else {
            fputs("cagey-ui --self-test: timed out waiting for state_snapshot over ui.sock\n", stderr)
            return 1
        }
        if !useExternal {
            guard let proj = box.projects.first, proj.totalGrantCount >= 6 else {
                fputs("cagey-ui --self-test: expected 6-category project profile in state_snapshot\n", stderr)
                return 1
            }
        }

        // 3. Instantiate SwiftUI views on MainActor to verify clean layout & binding construction
        MainActor.assumeIsolated {
            let state = AppState(paths: testPaths)
            state.sessions = reader.fetchSessions()
            state.requests = reader.fetchRequests(sessionKey: nil)
            state.toolCalls = reader.fetchToolCalls(sessionKey: nil)
            state.sshEvents = reader.fetchSSHEvents(sessionKey: nil)
            state.securityAlerts = reader.fetchSecurityAlerts(sessionKey: nil)
            state.timelineRows = reader.fetchTimeline(sessionKey: nil)
            state.proposals = reader.fetchRuleProposals()
            state.projects = box.projects

            let httpApproval = PendingApprovalModel(
                requestId: "req-http",
                kind: "http_request",
                harness: "agy",
                sessionKey: "agy:conv:c1",
                workspacePath: "/tmp/cagey-ws",
                binary: "curl",
                argv: ["curl", "https://api.example.com/v1"],
                scheme: "https",
                method: "GET",
                host: "api.example.com",
                port: 443,
                path: "/v1"
            )
            let codexApproval = PendingApprovalModel(
                requestId: "req-codex",
                kind: "tool_request",
                harness: "codex",
                sessionKey: "codex:conv:c3",
                workspacePath: "/tmp/cagey-ws",
                toolName: "request_host_command",
                summary: "docker compose up -d postgres",
                rationale: "Start local test database container",
                gitContext: "M internal/store/store.go"
            )
            let tapEv = HardwareTapEventModel(
                tapId: "tap-1",
                kind: "git-sign",
                sessionKey: "agy:conv:c1",
                repoName: "cagey",
                keyLabel: "SHA256:ed25519-sk",
                message: "Tap hardware token to sign Git commit in cagey"
            )

            _ = InspectorView(state: state)
            _ = TrustView(state: state, sessionWorkspacePath: "/tmp/cagey-ws")
            _ = ApprovalContentView(approval: httpApproval, onPreset: { _ in }, onCustomRule: { _ in })
            _ = ApprovalContentView(approval: codexApproval, onPreset: { _ in }, onCustomRule: { _ in })
            _ = HardwareTapHUDView(event: tapEv)
            _ = ProposalsView(proposals: state.proposals, onReview: { _, _ in })
        }

        print("cagey-ui self-test passed (globalMode=\(box.globalMode), projects=\(box.projects.count))")
        return 0
    }

    private static func seedFixtureDatabase(at dbPath: String) -> Bool {
        var db: OpaquePointer?
        guard sqlite3_open_v2(dbPath, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nil) == SQLITE_OK,
              let handle = db
        else {
            return false
        }
        defer { sqlite3_close_v2(handle) }

        let sql = """
        PRAGMA journal_mode=WAL;
        CREATE TABLE sessions (
            session_key TEXT PRIMARY KEY, harness TEXT NOT NULL, conversation_id TEXT,
            parent_conversation_id TEXT, title TEXT, auto_summary TEXT, custom_label TEXT,
            workspace_path TEXT, workspace_id TEXT, model_name TEXT, first_seen_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL, title_synced_at TEXT
        );
        CREATE TABLE tool_calls (
            tool_call_id TEXT PRIMARY KEY, session_key TEXT NOT NULL, harness TEXT NOT NULL,
            conversation_id TEXT, workspace_path TEXT, cwd TEXT, step_idx INTEGER,
            model_name TEXT, user_prompt_preview TEXT, started_at TEXT NOT NULL, ended_at TEXT,
            duration_ms INTEGER, tool_name TEXT NOT NULL, host_exec INTEGER NOT NULL DEFAULT 0,
            bypass_stripped INTEGER NOT NULL DEFAULT 0, target_summary TEXT, args_json TEXT,
            hook_decision TEXT NOT NULL, hook_reason TEXT, status TEXT NOT NULL DEFAULT 'running',
            error_text TEXT
        );
        CREATE TABLE requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, session_key TEXT NOT NULL,
            tool_call_id TEXT, harness TEXT NOT NULL, conversation_id TEXT, workspace_path TEXT,
            pid INTEGER, ppid INTEGER, exe_path TEXT, argv_json TEXT, cwd TEXT,
            scheme TEXT NOT NULL, method TEXT NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL,
            path TEXT NOT NULL, req_headers_json TEXT, req_body TEXT, req_size_bytes INTEGER NOT NULL DEFAULT 0,
            req_body_truncated INTEGER NOT NULL DEFAULT 0, req_body_omitted TEXT,
            credential_hashes TEXT NOT NULL DEFAULT '[]', credential_binding TEXT, decision TEXT NOT NULL,
            decision_source TEXT NOT NULL, matched_rule_id TEXT, status_code INTEGER,
            resp_headers_json TEXT, resp_body TEXT, resp_size_bytes INTEGER NOT NULL DEFAULT 0,
            resp_body_truncated INTEGER NOT NULL DEFAULT 0, resp_body_omitted TEXT,
            duration_ms INTEGER NOT NULL DEFAULT 0, error_text TEXT
        );
        CREATE TABLE ssh_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, session_key TEXT NOT NULL,
            tool_call_id TEXT, harness TEXT NOT NULL, conversation_id TEXT, workspace_path TEXT,
            kind TEXT NOT NULL, key_fingerprint TEXT, namespace TEXT, remote_host TEXT,
            remote_port INTEGER, decision TEXT NOT NULL, reason TEXT, duration_ms INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE security_alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, severity TEXT NOT NULL,
            kind TEXT NOT NULL, session_key TEXT NOT NULL, tool_call_id TEXT, harness TEXT NOT NULL,
            conversation_id TEXT, workspace_path TEXT, binding_id TEXT, target_host TEXT,
            summary TEXT NOT NULL, detail_json TEXT
        );
        CREATE TABLE rule_proposals (
            id TEXT PRIMARY KEY, created_at TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
            proposed_by TEXT NOT NULL, rationale TEXT NOT NULL, rule_yaml TEXT NOT NULL, reviewed_at TEXT,
            proposal_kind TEXT NOT NULL DEFAULT 'add', target_rule_id TEXT NOT NULL DEFAULT '',
            workspace_path TEXT
        );

        INSERT INTO sessions VALUES
          ('agy:conv:c1','agy','c1',NULL,'Antigravity Session',NULL,NULL,'/tmp/cagey-ws','cagey-ws-11223344','Gemini Carbon','2026-12-28T00:00:00Z','2026-12-28T00:00:05Z',NULL),
          ('claude:conv:c2','claude','c2',NULL,'Claude Session',NULL,NULL,'/tmp/cagey-ws','cagey-ws-11223344','Claude Opus','2026-12-28T00:00:00Z','2026-12-28T00:00:04Z',NULL),
          ('codex:conv:c3','codex','c3',NULL,'Codex Session',NULL,NULL,'/tmp/cagey-ws','cagey-ws-11223344','o3','2026-12-28T00:00:00Z','2026-12-28T00:00:03Z',NULL),
          ('omp:conv:c4','omp','c4',NULL,'Oh My Pi Session',NULL,NULL,'/tmp/cagey-ws','cagey-ws-11223344','sonnet','2026-12-28T00:00:00Z','2026-12-28T00:00:02Z',NULL),
          ('pi:conv:c5','pi','c5',NULL,'Pi Session',NULL,NULL,'/tmp/cagey-ws','cagey-ws-11223344','gemini','2026-12-28T00:00:00Z','2026-12-28T00:00:01Z',NULL),
          ('agy:conv:empty','agy','empty_conv',NULL,'Empty Historical',NULL,NULL,'/tmp/ws3','ws3-00000000','pro','2026-12-28T00:00:00Z','2026-12-28T00:00:00Z',NULL);

        INSERT INTO tool_calls VALUES
          ('tc1','agy:conv:c1','agy','c1','/tmp/cagey-ws','/tmp/cagey-ws',1,'pro','test','2026-12-28T00:00:01Z','2026-12-28T00:00:02Z',15,'run_command',0,1,'gcloud storage ls','{}','rewrite',NULL,'ok',NULL),
          ('tc2','codex:conv:c3','codex','c3','/tmp/cagey-ws','/tmp/cagey-ws',1,'o3','test','2026-12-28T00:00:03Z','2026-12-28T00:00:04Z',20,'request_host_command',1,0,'docker ps','{}','allow',NULL,'ok',NULL),
          ('tc3','omp:conv:c4','omp','c4','/tmp/cagey-ws','/tmp/cagey-ws',1,'sonnet','test','2026-12-28T00:00:02Z','2026-12-28T00:00:02Z',9,'bash',0,0,'go test ./...','{}','rewrite',NULL,'ok',NULL),
          ('tc4','pi:conv:c5','pi','c5','/tmp/cagey-ws','/tmp/cagey-ws',1,'gemini','test','2026-12-28T00:00:01Z','2026-12-28T00:00:01Z',12,'bash',0,0,'git commit -S -m init','{}','rewrite',NULL,'ok',NULL);

        INSERT INTO requests (timestamp,session_key,tool_call_id,harness,conversation_id,scheme,method,host,port,path,credential_binding,decision,decision_source,status_code)
          VALUES
          ('2026-12-28T00:00:01.5Z','agy:conv:c1','tc1','agy','c1','https','GET','storage.googleapis.com',443,'/storage/v1/b','gcloud:default','allow','project:net-1',200),
          ('2026-12-28T00:00:02.5Z','claude:conv:c2',NULL,'claude','c2','https','GET','s3.us-east-1.amazonaws.com',443,'/bucket','aws:prod','allow','project:net-2',200);

        INSERT INTO ssh_events (timestamp,session_key,tool_call_id,harness,conversation_id,workspace_path,kind,key_fingerprint,namespace,decision,duration_ms)
          VALUES ('2026-12-28T00:00:01.2Z','pi:conv:c5','tc4','pi','c5','/tmp/cagey-ws','git-sign','SHA256:ed25519-sk','git','allow',410);

        INSERT INTO security_alerts (timestamp,severity,kind,session_key,tool_call_id,harness,conversation_id,workspace_path,binding_id,target_host,summary,detail_json)
          VALUES ('2026-12-28T00:00:04.5Z','CRITICAL','exfiltration_attempt','agy:conv:c1','tc1','agy','c1','/tmp/cagey-ws','gcloud:default','evil.example.com','Blocked synthetic credential ya29.cagey_* sent to non-pinned host evil.example.com','{"surface":"header:Authorization"}');

        INSERT INTO rule_proposals VALUES
          ('prop1','2026-12-28T00:00:00Z','pending','mcp','Allow pkg.go.dev','id: allow-go\naction: allow\nscope:\n  type: workspace\nmatch:\n  host: pkg.go.dev\n',NULL,'add','','/tmp/cagey-ws'),
          ('prop2','2026-12-28T00:00:01Z','pending','mcp','Retire old rule','id: old-rule\naction: allow\nscope:\n  type: global\nmatch:\n  host: legacy.example.com\n',NULL,'remove','old-rule','/tmp/cagey-ws');
        """
        return sqlite3_exec(handle, sql, nil, nil, nil) == SQLITE_OK
    }

    private static func startMockUISockServer(at sockPath: String) -> Int32? {
        unlink(sockPath)
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(sockPath.utf8CString)
        guard bytes.count <= MemoryLayout.size(ofValue: addr.sun_path) else {
            _ = Darwin.close(fd)
            return nil
        }
        withUnsafeMutablePointer(to: &addr.sun_path) { sunPtr in
            let raw = UnsafeMutableRawPointer(sunPtr).assumingMemoryBound(to: CChar.self)
            for (i, c) in bytes.enumerated() { raw[i] = c }
        }
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)

        let bindRC = withUnsafePointer(to: &addr) { ptr -> Int32 in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.bind(fd, sa, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bindRC == 0, Darwin.listen(fd, 4) == 0 else {
            _ = Darwin.close(fd)
            return nil
        }
        _ = chmod(sockPath, 0o600)

        let thread = Thread {
            var clientAddr = sockaddr_un()
            var len = socklen_t(MemoryLayout<sockaddr_un>.size)
            let cfd = withUnsafeMutablePointer(to: &clientAddr) { ptr -> Int32 in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    Darwin.accept(fd, sa, &len)
                }
            }
            guard cfd >= 0 else { return }
            let payload = """
            {"type":"state_snapshot","globalMode":"active","defaultProjectMode":"steady","bypassDefaultMinutes":5,"activeListeners":["proxy=127.0.0.1:11111"],"harnesses":[{"harness":"agy","installed":true,"protected":true},{"harness":"omp","installed":true,"protected":false,"detail":"missing omp cagey.ts extension"}],"pendingProposalCount":2,"recentBlockedCount":1,"projects":[{"version":1,"workspaceId":"cagey-ws-11223344","workspacePath":"/tmp/cagey-ws","mode":"steady","effectiveMode":"steady","networkRules":[{"id":"net-1","action":"allow","scope":{"type":"workspace","workspace":"/tmp/cagey-ws"},"match":{"host":"storage.googleapis.com","methods":["GET"],"path":"/**"}}],"filesystemMounts":[{"id":"mnt-1","path":"/Users/test/Library/Caches/go-build","mode":"read-write"}],"localhost":{"id":"lh-1","mode":"ephemeral-test"},"sshHosts":[{"id":"ssh-1","host":"github.com","port":22}],"dotenvPolicy":{"mode":"kernel-denied","directFiles":[]},"allowedMcpTools":[{"id":"mcp-1","entry":"github:get_issue"}],"credentialBindings":[{"id":"cred-1","provider":"gcloud","profile":"default","hosts":["storage.googleapis.com"]}],"hostCommands":[{"id":"hc-1","argvPrefix":["docker","ps"],"lifetime":"workspace"}]}]}
            """.trimmingCharacters(in: .whitespacesAndNewlines) + "\n"
            payload.withCString { cstr in
                _ = Darwin.write(cfd, cstr, strlen(cstr))
            }
            Thread.sleep(forTimeInterval: 0.2)
            _ = Darwin.close(cfd)
        }
        thread.start()
        return fd
    }

    private static func cleanup(tempRoot: String?, listenFD: Int32) {
        if listenFD >= 0 {
            _ = Darwin.close(listenFD)
        }
        if let root = tempRoot {
            try? FileManager.default.removeItem(atPath: root)
        }
    }
}

@main
struct CageyUIMain {
    static func main() {
        if CommandLine.arguments.contains("--self-test") {
            let code = SelfTestRunner.run()
            Darwin.exit(code)
        }
        if let idx = CommandLine.arguments.firstIndex(of: "--render-snapshots"),
           idx + 1 < CommandLine.arguments.count {
            let outDir = CommandLine.arguments[idx + 1]
            let code = MainActor.assumeIsolated {
                SnapshotHarness.run(outputDir: outDir)
            }
            Darwin.exit(code)
        }
        if let idx = CommandLine.arguments.firstIndex(of: "--render-docs-screenshots"),
           idx + 1 < CommandLine.arguments.count {
            let outDir = CommandLine.arguments[idx + 1]
            let code = MainActor.assumeIsolated {
                SnapshotHarness.runDocsScreenshots(outputDir: outDir)
            }
            Darwin.exit(code)
        }

        MainActor.assumeIsolated {
            var psn = ProcessSerialNumber(highLongOfPSN: 0, lowLongOfPSN: UInt32(kCurrentProcess))
            _ = TransformProcessType(&psn, ProcessApplicationTransformState(kProcessTransformToUIElementApplication))
            let app = NSApplication.shared
            app.setActivationPolicy(.accessory)
            let delegate = AppDelegate()
            app.delegate = delegate
            withExtendedLifetime(delegate) {
                app.run()
            }
        }
    }
}
