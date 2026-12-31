import SwiftUI

public enum InspectorTab: String, CaseIterable, Identifiable, Sendable {
    case traffic = "Activity"
    case proposals = "Proposals"
    public var id: String { rawValue }
}

public enum StreamMode: String, CaseIterable, Identifiable, Sendable {
    case fullTimeline = "Timeline"
    case networkOnly = "Network"
    case projectTrust = "Project Trust"
    public var id: String { rawValue }
}

private enum SidebarItem: Hashable {
    case allActivity
    case blockedOnly
    case proposals
    case session(String)
}

private enum RequestInspectorSection: String, CaseIterable, Identifiable {
    case summary = "Summary"
    case headers = "Headers"
    case payload = "Payload"
    var id: String { rawValue }
}

private enum ToolInspectorSection: String, CaseIterable, Identifiable {
    case summary = "Summary"
    case arguments = "Arguments"
    case requests = "Events"
    var id: String { rawValue }
}

public struct InspectorView: View {
    @ObservedObject public var state: AppState

    @State private var sidebarSelection: SidebarItem = .allActivity
    @State private var streamMode: StreamMode = .fullTimeline
    @State private var searchQuery: String = ""
    @State private var methodFilter: String = "ALL"
    @State private var selectedTimelineID: String?
    @State private var pendingJumpTimelineID: String?
    @State private var reqDetailSection: RequestInspectorSection = .summary
    @State private var toolDetailSection: ToolInspectorSection = .summary

    @State private var editingSession: SessionRow?
    @State private var labelDraft: String = ""
    @State private var copiedHeaderTarget: Bool = false
    @State private var copyFeedbackGeneration: UInt64 = 0

    // Interactive Rule Builder state when inspecting a blocked request
    @State private var inspectorPresetID: String = ""
    @State private var inspectorShowCustomRule: Bool = false
    @State private var inspectorExpandBuilderWhenAllowed: Bool = false
    @State private var inspectorCustomScope: String = "workspace"
    @State private var inspectorCustomHost: String = ""
    @State private var inspectorCustomSubdomains: Bool = false
    @State private var inspectorCustomRestrictPort: Bool = false
    @State private var inspectorCustomMethodMode: String = "current"
    @State private var inspectorCustomPath: String = "/**"

    public init(
        state: AppState,
        initialSelectionID: String? = nil,
        initialReqSection: String = "Summary",
        initialStreamMode: StreamMode = .fullTimeline,
        initialSessionKey: String? = nil,
        initialBlockedOnly: Bool = false
    ) {
        self.state = state
        self._selectedTimelineID = State(initialValue: initialSelectionID)
        self._streamMode = State(initialValue: initialStreamMode)
        if initialBlockedOnly {
            self._sidebarSelection = State(initialValue: .blockedOnly)
        } else if let sk = initialSessionKey, !sk.isEmpty {
            self._sidebarSelection = State(initialValue: .session(sk))
        }
        if let sec = RequestInspectorSection(rawValue: initialReqSection) {
            self._reqDetailSection = State(initialValue: sec)
        }
    }

    private var activeSessionFilter: String? {
        if case .session(let key) = sidebarSelection {
            return key
        }
        return nil
    }

    private var activeSessionWorkspacePath: String? {
        guard let sk = activeSessionFilter else { return nil }
        return state.sessions.first(where: { $0.sessionKey == sk })?.workspacePath
    }

    private var activeDecisionFilter: String {
        if case .blockedOnly = sidebarSelection {
            return "BLOCKED"
        }
        return "ALL"
    }

    private var filteredAlertsForBanner: [SecurityAlertRow] {
        state.securityAlerts.filter { al in
            guard let sk = activeSessionFilter else { return true }
            let selectedConv = state.sessions.first(where: { $0.sessionKey == sk })?.conversationId
            return al.sessionKey == sk || (selectedConv != nil && !(selectedConv!.isEmpty) && al.conversationId == selectedConv)
        }
    }

    private var displayedRows: [TimelineRow] {
        let base: [TimelineRow]
        if streamMode == .networkOnly {
            base = state.requests.map { .httpRequest($0, linkedToTool: false) }
        } else {
            base = state.timelineRows
        }
        return base.filter { rowMatchesActiveFilters($0) }
    }

    private func rowMatchesActiveFilters(_ row: TimelineRow) -> Bool {
        if let sk = activeSessionFilter {
            let selectedConv = state.sessions.first(where: { $0.sessionKey == sk })?.conversationId
            let keyMatch = (row.sessionKey == sk)
            let convMatch = (selectedConv != nil && !(selectedConv!.isEmpty) && row.conversationId == selectedConv)
            if !keyMatch && !convMatch {
                return false
            }
        }
        if activeDecisionFilter == "BLOCKED" {
            switch row {
            case .toolCall(let tc):
                let blocked = (tc.status == "denied" || tc.status == "error" || tc.hookDecision == "deny" || tc.hostExec)
                if !blocked { return false }
            case .httpRequest(let rq, _):
                if rq.decision != "deny" { return false }
            case .sshEvent(let ev, _):
                if ev.decision != "deny" { return false }
            case .securityAlert:
                break
            }
        }
        if methodFilter != "ALL" {
            switch row {
            case .httpRequest(let rq, _):
                if rq.method.uppercased() != methodFilter.uppercased() { return false }
            default:
                return false
            }
        }
        let q = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if !q.isEmpty {
            switch row {
            case .toolCall(let tc):
                let hay = "\(tc.toolName) \(tc.targetSummary ?? "") \(tc.harness)".lowercased()
                if !hay.contains(q) { return false }
            case .httpRequest(let rq, _):
                let hay = "\(rq.method) \(rq.host) \(rq.path) \(rq.credentialBinding ?? "")".lowercased()
                if !hay.contains(q) { return false }
            case .sshEvent(let ev, _):
                let hay = "\(ev.kind) \(ev.remoteHost ?? "") \(ev.keyFingerprint ?? "")".lowercased()
                if !hay.contains(q) { return false }
            case .securityAlert(let al, _):
                let hay = "\(al.severity) \(al.kind) \(al.summary) \(al.targetHost ?? "") \(al.bindingId ?? "")".lowercased()
                if !hay.contains(q) { return false }
            }
        }
        return true
    }

    private var blockedTotalCount: Int {
        let reqDenied = state.sessions.reduce(0) { $0 + $1.deniedCount }
        let hostExecCnt = state.sessions.reduce(0) { $0 + $1.hostExecCount }
        let alertCnt = state.securityAlerts.count
        return reqDenied + hostExecCnt + alertCnt
    }

    public var body: some View {
        VStack(spacing: 0) {
            unifiedTopToolbar

            Rectangle()
                .fill(AGTheme.divider)
                .frame(height: 1)

            HStack(spacing: 0) {
                // 1. 242px Session Picker / Activity Sidebar
                sidebarPane
                    .frame(width: 242)

                Rectangle()
                    .fill(AGTheme.divider)
                    .frame(width: 1)

                // 2. Content & Detail Panes
                if sidebarSelection == .proposals || state.selectedInspectorTab == .proposals {
                    ProposalsView(proposals: state.proposals) { propId, approve in
                        state.reviewProposal(proposalId: propId, approve: approve)
                    }
                } else if streamMode == .projectTrust {
                    TrustView(
                        state: state,
                        sessionWorkspacePath: activeSessionWorkspacePath,
                        searchQuery: searchQuery,
                        onJumpToTimeline: { targetTimelineID, targetSessionKey, targetMode in
                            jumpFromTrustToTimeline(
                                timelineID: targetTimelineID,
                                sessionKey: targetSessionKey,
                                preferredMode: targetMode
                            )
                        }
                    )
                } else {
                    HStack(spacing: 0) {
                        eventTablePane
                            .frame(minWidth: 560, maxWidth: .infinity)

                        Rectangle()
                            .fill(AGTheme.divider)
                            .frame(width: 1)

                        detailInspectorPane
                            .frame(width: 395)
                    }
                }
            }
        }
        .frame(minWidth: 1200, minHeight: 620)
        .background(AGTheme.canvasBg)
        .ignoresSafeArea(.container, edges: .top)
        .onAppear {
            if state.selectedInspectorTab == .proposals {
                sidebarSelection = .proposals
            }
            if selectedTimelineID == nil, let first = displayedRows.first {
                selectedTimelineID = first.id
            }
        }
        .onChange(of: state.selectedInspectorTab) { _, newTab in
            if newTab == .proposals && sidebarSelection != .proposals {
                sidebarSelection = .proposals
            } else if newTab == .traffic && sidebarSelection == .proposals {
                sidebarSelection = .allActivity
            }
        }
        .onChange(of: sidebarSelection) { _, newItem in
            if newItem == .proposals {
                state.selectedInspectorTab = .proposals
            } else {
                if state.selectedInspectorTab == .proposals {
                    state.selectedInspectorTab = .traffic
                }
                reloadFiltered()
            }
        }
        .onChange(of: streamMode) { _, _ in
            reloadFiltered()
            reconcileSelection()
        }
        .onChange(of: searchQuery) { _, _ in
            reloadFiltered()
        }
        .onChange(of: methodFilter) { _, _ in
            reloadFiltered()
        }
        .onChange(of: selectedTimelineID) { _, _ in
            copiedHeaderTarget = false
            syncInspectorRuleBuilderForSelectedRequest()
        }
        .onChange(of: state.requests) { _, _ in reconcileSelection() }
        .onChange(of: state.timelineRows) { _, _ in reconcileSelection() }
        .sheet(item: $editingSession) { sess in
            sessionLabelSheet(sess)
        }
    }

    private var unifiedTopToolbar: some View {
        let isProposals = (sidebarSelection == .proposals || state.selectedInspectorTab == .proposals)
        return ZStack {
            HStack(spacing: 12) {
                // Leave clean 78px space on the left for macOS window traffic lights
                VStack(alignment: .leading, spacing: 1) {
                    Text("cagey")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(AGTheme.textPrimary)
                    Text(windowSubtitle)
                        .font(.system(size: 10.5))
                        .foregroundStyle(AGTheme.textMuted)
                        .lineLimit(1)
                }
                .padding(.leading, 78)

                Spacer()

                // Action controls & dark search field on the right
                HStack(spacing: 8) {
                    Menu {
                        Button {
                            state.setGlobalMode("active")
                        } label: {
                            Label("Active (Enforce Project Modes)", systemImage: state.globalMode == "active" ? "checkmark" : "bolt.shield")
                        }
                        Button {
                            state.setGlobalMode("lockdown")
                        } label: {
                            Label("Lockdown (Block All)", systemImage: state.globalMode == "lockdown" ? "checkmark" : "xmark.shield")
                        }
                        Divider()
                        if state.globalMode == "bypass" {
                            Button {
                                state.setGlobalMode("active")
                            } label: {
                                Label("End Global Bypass Now", systemImage: "stop.circle")
                            }
                        }
                        Menu("Bypass (Allow All)") {
                            ForEach(AppState.bypassPresetMinutes, id: \.self) { mins in
                                let suffix = (mins == state.bypassDefaultMinutes) ? " (Default)" : ""
                                Button("\(mins) minutes\(suffix)") {
                                    state.setGlobalBypass(minutes: mins)
                                }
                            }
                        }
                    } label: {
                        HStack(spacing: 5) {
                            Image(systemName: globalPostureSymbolName)
                                .font(.system(size: 11.5))
                                .foregroundStyle(globalPostureColor)
                            Text("Global: \(state.globalModeBadgeText)")
                                .font(.system(size: 11, weight: .medium).monospacedDigit())
                                .foregroundStyle(AGTheme.textSecondary)
                        }
                        .padding(.horizontal, 9)
                        .padding(.vertical, 5)
                        .background(RoundedRectangle(cornerRadius: 6).fill(AGTheme.trackBg))
                        .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(AGTheme.divider, lineWidth: 1))
                    }
                    .menuStyle(.borderlessButton)
                    .fixedSize()
                    .help("Change machine-wide proxy override (Active, Lockdown, or Bypass)")

                    Menu {
                        Picker("HTTP Method", selection: $methodFilter) {
                            Text("All Methods").tag("ALL")
                            Divider()
                            Text("GET").tag("GET")
                            Text("POST").tag("POST")
                            Text("PUT").tag("PUT")
                            Text("DELETE").tag("DELETE")
                            Text("CONNECT").tag("CONNECT")
                        }
                    } label: {
                        HStack(spacing: 5) {
                            Image(systemName: methodFilter == "ALL" ? "line.3.horizontal.decrease.circle" : "line.3.horizontal.decrease.circle.fill")
                                .font(.system(size: 11.5))
                                .foregroundStyle(methodFilter == "ALL" ? AGTheme.textSecondary : AGTheme.cyan)
                            Text(methodFilter == "ALL" ? "Method" : methodFilter)
                                .font(.system(size: 11, weight: .medium))
                                .foregroundStyle(AGTheme.textSecondary)
                        }
                        .padding(.horizontal, 9)
                        .padding(.vertical, 5)
                        .background(RoundedRectangle(cornerRadius: 6).fill(AGTheme.trackBg))
                        .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(AGTheme.divider, lineWidth: 1))
                    }
                    .menuStyle(.borderlessButton)
                    .fixedSize()
                    .help("Filter by HTTP method")

                    Button {
                        reloadFiltered()
                    } label: {
                        Image(systemName: "arrow.clockwise")
                            .font(.system(size: 11.5, weight: .medium))
                            .foregroundStyle(AGTheme.textSecondary)
                            .frame(width: 26, height: 26)
                            .background(RoundedRectangle(cornerRadius: 6).fill(AGTheme.trackBg))
                            .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(AGTheme.divider, lineWidth: 1))
                    }
                    .buttonStyle(.plain)
                    .help("Refresh activity log")

                    HStack(spacing: 6) {
                        Image(systemName: "magnifyingglass")
                            .font(.system(size: 11))
                            .foregroundStyle(AGTheme.textMuted)
                        TextField("Filter host, path, tool…", text: $searchQuery)
                            .textFieldStyle(.plain)
                            .font(.system(size: 11.5))
                            .foregroundStyle(AGTheme.textPrimary)
                        if !searchQuery.isEmpty {
                            Button {
                                searchQuery = ""
                            } label: {
                                Image(systemName: "xmark.circle.fill")
                                    .font(.system(size: 10.5))
                                    .foregroundStyle(AGTheme.textMuted)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .padding(.horizontal, 9)
                    .frame(width: 196, height: 26)
                    .background(RoundedRectangle(cornerRadius: 6).fill(AGTheme.codeBg))
                    .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(AGTheme.codeBorder, lineWidth: 1))
                }
                .padding(.trailing, 14)
            }

            // Centered Antigravity Segmented Mode Picker
            AGPillTabs(
                items: StreamMode.allCases.map { ($0.rawValue, $0) },
                selection: $streamMode
            )
            .frame(width: 276)
            .opacity(isProposals ? 0.45 : 1.0)
            .allowsHitTesting(!isProposals)
        }
        .frame(height: 46)
        .background(AGTheme.toolbarBg)
    }

    private var globalPostureSymbolName: String {
        switch state.globalMode {
        case "lockdown": return "xmark.shield.fill"
        case "bypass": return "exclamationmark.shield"
        default: return "bolt.shield.fill"
        }
    }

    private var globalPostureColor: Color {
        switch state.globalMode {
        case "lockdown": return AGTheme.red
        case "bypass": return AGTheme.yellow
        default: return AGTheme.blue
        }
    }

    private var windowSubtitle: String {
        if !state.ipcConnected {
            return "Daemon Offline • Read-Only Log"
        }
        let listenerText = state.activeListeners
            .map { $0.replacingOccurrences(of: "proxy=", with: "") }
            .joined(separator: ", ")
        let badge = "Global: \(state.globalModeBadgeText)"
        if listenerText.isEmpty {
            return badge
        }
        return "\(badge) • \(listenerText)"
    }

    private func reloadFiltered() {
        state.refreshSQLiteData(
            sessionKey: activeSessionFilter,
            searchQuery: searchQuery,
            methodFilter: methodFilter,
            decisionFilter: activeDecisionFilter
        )
    }

    private func jumpFromTrustToTimeline(
        timelineID: String,
        sessionKey: String?,
        preferredMode: StreamMode = .fullTimeline
    ) {
        state.focusedTrustGrantID = nil
        if methodFilter != "ALL" {
            methodFilter = "ALL"
        }
        if !searchQuery.isEmpty {
            searchQuery = ""
        }
        let cleanSK = sessionKey?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        switch sidebarSelection {
        case .blockedOnly, .proposals:
            sidebarSelection = cleanSK.isEmpty ? .allActivity : .session(cleanSK)
        case .session(let curSK):
            if !cleanSK.isEmpty && curSK != cleanSK {
                sidebarSelection = .session(cleanSK)
            } else if cleanSK.isEmpty {
                sidebarSelection = .allActivity
            }
        case .allActivity:
            break
        }
        pendingJumpTimelineID = timelineID
        selectedTimelineID = timelineID
        streamMode = preferredMode
        reloadFiltered()
    }

    private func navigateToGrantInProjectTrust(rq: RequestRow, grantId: String, targetWS: String) {
        state.focusedTrustWorkspacePath = targetWS
        state.focusedTrustGrantID = grantId
        streamMode = .projectTrust
    }

    private func reconcileSelection() {
        let rows = displayedRows
        if let pending = pendingJumpTimelineID {
            if rows.contains(where: { $0.id == pending }) {
                selectedTimelineID = pending
                pendingJumpTimelineID = nil
                return
            }
            // Wait for in-flight async SQLite refresh before clobbering pending target ID.
            return
        }
        if rows.isEmpty {
            selectedTimelineID = nil
            return
        }
        if let cur = selectedTimelineID, rows.contains(where: { $0.id == cur }) {
            return
        }
        selectedTimelineID = rows.first?.id
    }

    // MARK: - Left Session Picker & Activity Sidebar (242px)

    private var sidebarPane: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                VStack(alignment: .leading, spacing: 2) {
                    sidebarSectionHeader("ACTIVITY")

                    sidebarNavRow(
                        item: .allActivity,
                        icon: "list.bullet.rectangle",
                        title: "All Activity",
                        count: nil,
                        badgeColor: AGTheme.textSecondary
                    )

                    sidebarNavRow(
                        item: .blockedOnly,
                        icon: "exclamationmark.shield",
                        title: "Blocked & Alerts",
                        count: blockedTotalCount > 0 ? blockedTotalCount : nil,
                        badgeColor: !state.securityAlerts.isEmpty ? AGTheme.red : AGTheme.textSecondary
                    )

                    sidebarNavRow(
                        item: .proposals,
                        icon: "doc.badge.gearshape",
                        title: "Proposals",
                        count: state.pendingProposalCount > 0 ? state.pendingProposalCount : nil,
                        badgeColor: state.pendingProposalCount > 0 ? AGTheme.yellow : AGTheme.textSecondary
                    )
                }

                VStack(alignment: .leading, spacing: 2) {
                    sidebarSectionHeader("SESSIONS")

                    if state.sessions.isEmpty {
                        Text("No active sessions")
                            .font(.system(size: 11.5))
                            .foregroundStyle(AGTheme.textMuted)
                            .padding(.horizontal, 10)
                            .padding(.vertical, 4)
                    } else {
                        ForEach(state.sessions) { sess in
                            sidebarSessionRow(sess)
                        }
                    }
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 14)
        }
        .background(AGTheme.sidebarBg)
    }

    private func sidebarSectionHeader(_ title: String) -> some View {
        Text(title)
            .font(.system(size: 10, weight: .semibold))
            .tracking(0.6)
            .foregroundStyle(AGTheme.textMuted)
            .padding(.horizontal, 8)
            .padding(.bottom, 4)
    }

    private func sidebarNavRow(
        item: SidebarItem,
        icon: String,
        title: String,
        count: Int?,
        badgeColor: Color
    ) -> some View {
        let selected = (sidebarSelection == item)
        return Button {
            sidebarSelection = item
        } label: {
            HStack(spacing: 8) {
                Image(systemName: icon)
                    .font(.system(size: 12.5, weight: .medium))
                    .foregroundStyle(selected ? AGTheme.blue : AGTheme.textSecondary)
                    .frame(width: 16)

                Text(title)
                    .font(.system(size: 12.5, weight: selected ? .medium : .regular))
                    .foregroundStyle(selected ? AGTheme.textPrimary : AGTheme.textSecondary)
                    .lineLimit(1)

                Spacer(minLength: 4)

                if let c = count {
                    Text("\(c)")
                        .font(.system(size: 10.5, weight: .medium).monospacedDigit())
                        .padding(.horizontal, 6)
                        .padding(.vertical, 1.5)
                        .background(AGTheme.pillBg)
                        .foregroundStyle(badgeColor)
                        .clipShape(Capsule())
                }
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 5.5)
            .background(
                RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .fill(selected ? AGTheme.selectedPillBg : Color.clear)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .strokeBorder(selected ? AGTheme.selectedPillBorder : Color.clear, lineWidth: 1)
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    private func sidebarSessionRow(_ sess: SessionRow) -> some View {
        let item = SidebarItem.session(sess.sessionKey)
        let selected = (sidebarSelection == item)
        let totalEvents = sess.totalEventCount

        return Button {
            sidebarSelection = item
        } label: {
            HStack(spacing: 7) {
                if sess.isSubagentChild {
                    HStack(spacing: 4) {
                        Image(systemName: "arrow.turn.down.right")
                            .font(.system(size: 9.5, weight: .medium))
                            .foregroundStyle(AGTheme.textMuted)
                        AGProcessIcon(harness: sess.harness, isSelected: selected)
                            .scaleEffect(0.9)
                    }
                    .padding(.leading, 6)
                } else {
                    AGProcessIcon(harness: sess.harness, isSelected: selected)
                }

                VStack(alignment: .leading, spacing: 1) {
                    Text(sess.displayName)
                        .font(.system(size: 12, weight: selected ? .medium : .regular))
                        .foregroundStyle(selected ? AGTheme.textPrimary : AGTheme.textSecondary)
                        .lineLimit(1)

                    if let ws = sess.workspacePath, !ws.isEmpty, !sess.isSubagentChild {
                        Text((ws as NSString).lastPathComponent)
                            .font(.system(size: 10.5))
                            .foregroundStyle(AGTheme.textMuted)
                            .lineLimit(1)
                    }
                }

                Spacer(minLength: 4)

                if sess.alertCount > 0 || sess.deniedCount > 0 {
                    Circle()
                        .fill(AGTheme.red)
                        .frame(width: 5.5, height: 5.5)
                } else if sess.hostExecCount > 0 {
                    Circle()
                        .fill(AGTheme.yellow)
                        .frame(width: 5.5, height: 5.5)
                }

                if totalEvents > 0 {
                    Text("\(totalEvents)")
                        .font(.system(size: 10.5).monospacedDigit())
                        .foregroundStyle(selected ? AGTheme.textSecondary : AGTheme.textMuted)
                }
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 5.5)
            .background(
                RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .fill(selected ? AGTheme.selectedPillBg : Color.clear)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .strokeBorder(selected ? AGTheme.selectedPillBorder : Color.clear, lineWidth: 1)
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help("\(sess.displayName) • \(sess.harness)")
        .contextMenu {
            Button("Inspect Project Trust") {
                sidebarSelection = item
                streamMode = .projectTrust
            }
            Divider()
            Button("Set Custom Label…") {
                labelDraft = sess.customLabel ?? ""
                editingSession = sess
            }
            if let cid = sess.conversationId, !cid.isEmpty {
                Button("Copy Conversation ID") {
                    MacFormat.copyToPasteboard(cid)
                }
            }
        }
    }

    // MARK: - Middle Tabular Event Stream

    private var opColumnWidth: CGFloat {
        streamMode == .networkOnly ? 48 : 28
    }

    private var tableColumnHeader: some View {
        VStack(spacing: 0) {
            HStack(spacing: 0) {
                Text("")
                    .frame(width: 14)
                columnHeaderLabel("Time", width: 66, alignment: .leading)
                columnHeaderLabel(streamMode == .networkOnly ? "Method" : "Op", width: opColumnWidth, alignment: .leading)
                Text("Target")
                    .font(.system(size: 11, weight: .medium))
                    .foregroundStyle(AGTheme.textMuted)
                    .frame(maxWidth: .infinity, alignment: .leading)
                columnHeaderLabel("Status", width: 48, alignment: .trailing)
            }
            .padding(.horizontal, 12)
            .frame(height: 26)
            .background(AGTheme.inspectorBg)

            Rectangle()
                .fill(AGTheme.divider)
                .frame(height: 1)
        }
    }

    @ViewBuilder
    private var exfiltrationBannerView: some View {
        if let latestAlert = filteredAlertsForBanner.first {
            Button {
                if streamMode == .networkOnly {
                    streamMode = .fullTimeline
                }
                selectedTimelineID = "al:\(latestAlert.id)"
            } label: {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.shield.fill")
                        .font(.system(size: 12.5, weight: .semibold))
                        .foregroundStyle(AGTheme.red)

                    Text("EXFILTRATION TRIPWIRE")
                        .font(.system(size: 10, weight: .bold, design: .monospaced))
                        .foregroundStyle(AGTheme.red)
                        .padding(.horizontal, 5.5)
                        .padding(.vertical, 2)
                        .background(RoundedRectangle(cornerRadius: 4).fill(AGTheme.red.opacity(0.16)))

                    Text(latestAlert.summary)
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundStyle(AGTheme.textPrimary)
                        .lineLimit(1)
                        .truncationMode(.tail)

                    Spacer()

                    Text("Inspect →")
                        .font(.system(size: 11, weight: .medium))
                        .foregroundStyle(AGTheme.red)
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 7)
                .background(AGTheme.red.opacity(0.10))
                .overlay(alignment: .bottom) {
                    Rectangle().fill(AGTheme.red.opacity(0.32)).frame(height: 1)
                }
            }
            .buttonStyle(.plain)
        }
    }

    @ViewBuilder
    private var sessionProjectHeaderBar: some View {
        if let rawWS = activeSessionWorkspacePath {
            let ws = AppState.cleanWorkspacePath(rawWS)
            if !ws.isEmpty {
                VStack(spacing: 0) {
                    HStack(spacing: 8) {
                        Image(systemName: "folder.fill")
                            .font(.system(size: 11))
                            .foregroundStyle(AGTheme.blue)

                        Text((ws as NSString).lastPathComponent)
                            .font(.system(size: 11.5, weight: .semibold))
                            .foregroundStyle(AGTheme.textPrimary)

                        Text(MacFormat.tildePath(ws))
                            .font(.system(size: 10.5, design: .monospaced))
                            .foregroundStyle(AGTheme.textMuted)
                            .lineLimit(1)
                            .truncationMode(.middle)

                        Spacer()

                        AGProjectModeMenu(state: state, workspacePath: ws)

                        Button {
                            state.focusedTrustWorkspacePath = ws
                            streamMode = .projectTrust
                        } label: {
                            Text("Trust →")
                                .font(.system(size: 10.5, weight: .medium))
                                .foregroundStyle(AGTheme.blue)
                        }
                        .buttonStyle(.plain)
                    }
                    .padding(.horizontal, 12)
                    .frame(height: 30)
                    .background(AGTheme.inspectorBg)

                    Rectangle()
                        .fill(AGTheme.divider)
                        .frame(height: 1)
                }
            }
        }
    }

    @ViewBuilder
    private var unprotectedHarnessesBannerView: some View {
        if let first = state.unprotectedHarnesses.first {
            let extraCount = state.unprotectedHarnesses.count - 1
            HStack(spacing: 8) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(AGTheme.yellow)

                Text("UNPROTECTED AGENT")
                    .font(.system(size: 10, weight: .bold, design: .monospaced))
                    .foregroundStyle(AGTheme.yellow)
                    .padding(.horizontal, 5.5)
                    .padding(.vertical, 2)
                    .background(RoundedRectangle(cornerRadius: 4).fill(AGTheme.yellow.opacity(0.16)))

                Text(
                    extraCount > 0
                        ? "\(first.harness) (+\(extraCount) more) is installed on this Mac without cagey hooks."
                        : "\(first.harness) is installed on this Mac without cagey hooks."
                )
                .font(.system(size: 11.5, weight: .medium))
                .foregroundStyle(AGTheme.textPrimary)
                .lineLimit(1)
                .truncationMode(.tail)

                Spacer()

                Button {
                    state.setHarnessIgnored(first.harness, ignored: true)
                } label: {
                    Text("Ignore")
                        .font(.system(size: 10.5, weight: .medium))
                        .foregroundStyle(AGTheme.textMuted)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 3)
                }
                .buttonStyle(.plain)

                Button {
                    state.protectHarness(first.harness)
                } label: {
                    Text("Protect \(first.harness)")
                        .font(.system(size: 10.5, weight: .semibold))
                        .foregroundStyle(AGTheme.canvasBg)
                        .padding(.horizontal, 9)
                        .padding(.vertical, 3.5)
                        .background(RoundedRectangle(cornerRadius: 5).fill(AGTheme.yellow))
                }
                .buttonStyle(.plain)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 6.5)
            .background(AGTheme.yellow.opacity(0.09))
            .overlay(alignment: .bottom) {
                Rectangle().fill(AGTheme.yellow.opacity(0.28)).frame(height: 1)
            }
        }
    }

    private var eventTablePane: some View {
        let rows = displayedRows
        return VStack(spacing: 0) {
            sessionProjectHeaderBar
            unprotectedHarnessesBannerView
            exfiltrationBannerView

            if rows.isEmpty {
                tableColumnHeader

                VStack(spacing: 6) {
                    Image(systemName: "waveform.path.ecg")
                        .font(.system(size: 26, weight: .light))
                        .foregroundStyle(AGTheme.textMuted)
                    Text("No Matching Activity")
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(AGTheme.textSecondary)
                    Text("Tool calls, L7 requests, hardware-tapped SSH signatures, and alerts appear here.")
                        .font(.system(size: 11.5))
                        .foregroundStyle(AGTheme.textMuted)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(AGTheme.canvasBg)
            } else {
                // Pinned header inside ScrollView guarantees Status never overlaps the macOS vertical scrollbar.
                ScrollViewReader { scrollProxy in
                    ScrollView {
                        LazyVStack(spacing: 0, pinnedViews: [.sectionHeaders]) {
                            Section {
                                ForEach(Array(rows.enumerated()), id: \.element.id) { idx, item in
                                    tabularTimelineRow(item, striped: idx % 2 == 1)
                                        .id(item.id)
                                }
                            } header: {
                                tableColumnHeader
                            }
                        }
                    }
                    .onAppear {
                        if let sel = selectedTimelineID {
                            DispatchQueue.main.async {
                                scrollProxy.scrollTo(sel, anchor: .center)
                            }
                        }
                    }
                    .onChange(of: selectedTimelineID) { _, newSel in
                        if let sel = newSel {
                            withAnimation(.easeInOut(duration: 0.16)) {
                                scrollProxy.scrollTo(sel, anchor: .center)
                            }
                        }
                    }
                }
                .background(AGTheme.canvasBg)
                .focusable()
                .focusEffectDisabled()
                .onKeyPress(.upArrow) {
                    moveSelection(delta: -1)
                    return .handled
                }
                .onKeyPress(.downArrow) {
                    moveSelection(delta: 1)
                    return .handled
                }
            }
        }
    }

    private func moveSelection(delta: Int) {
        let rows = displayedRows
        guard !rows.isEmpty else { return }
        guard let cur = selectedTimelineID,
              let idx = rows.firstIndex(where: { $0.id == cur })
        else {
            selectedTimelineID = rows.first?.id
            return
        }
        let next = min(max(0, idx + delta), rows.count - 1)
        selectedTimelineID = rows[next].id
    }

    private func columnHeaderLabel(_ title: String, width: CGFloat, alignment: Alignment) -> some View {
        Text(title)
            .font(.system(size: 11, weight: .medium))
            .foregroundStyle(AGTheme.textMuted)
            .frame(width: width, alignment: alignment)
    }

    private func tabularTimelineRow(_ item: TimelineRow, striped: Bool) -> some View {
        let isSelected = (selectedTimelineID == item.id)

        return Button {
            selectedTimelineID = item.id
        } label: {
            Group {
                switch item {
                case .toolCall(let tc):
                    tabularToolRow(tc, isSelected: isSelected)
                case .httpRequest(let rq, let linked):
                    tabularRequestRow(rq, indented: linked && streamMode == .fullTimeline)
                case .sshEvent(let ev, let linked):
                    tabularSSHEventRow(ev, indented: linked && streamMode == .fullTimeline)
                case .securityAlert(let al, let linked):
                    tabularAlertRow(al, indented: linked && streamMode == .fullTimeline)
                }
            }
            .padding(.horizontal, 12)
            .frame(height: 27)
            .frame(maxWidth: .infinity)
            .background(
                isSelected
                    ? AGTheme.selectedRowBg
                    : (striped ? AGTheme.rowStripeBg : Color.clear)
            )
            .overlay(alignment: .leading) {
                if isSelected {
                    Rectangle()
                        .fill(AGTheme.blue)
                        .frame(width: 2.5)
                }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    private func tabularToolRow(_ tc: ToolCallRow, isSelected: Bool) -> some View {
        let isDenied = (tc.status == "denied" || tc.hookDecision == "deny")
        let isErr = (tc.status == "error")
        let isRunning = (tc.status == "running")
        let fullTarget = (tc.targetSummary ?? "").trimmingCharacters(in: .whitespacesAndNewlines)

        return HStack(spacing: 0) {
            ZStack {
                if isDenied || isErr {
                    Circle()
                        .fill(AGTheme.red)
                        .frame(width: 6, height: 6)
                        .help(isDenied ? "Denied by policy" : "Tool execution error")
                } else if tc.hostExec {
                    Circle()
                        .fill(AGTheme.yellow)
                        .frame(width: 6, height: 6)
                        .help("Promoted host command (request_host_command)")
                }
            }
            .frame(width: 14, alignment: .leading)

            Text(MacFormat.shortClockTime(tc.startedAt))
                .font(.system(size: 11, design: .monospaced).monospacedDigit())
                .foregroundStyle(AGTheme.textMuted)
                .frame(width: 66, alignment: .leading)

            Image(systemName: AGToolIcon.symbol(for: tc.toolName))
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(isSelected ? AGTheme.blue : AGTheme.textSecondary)
                .frame(width: opColumnWidth, alignment: .leading)
                .help(tc.toolName)

            Text(MacFormat.tildePath(tc.targetSummary))
                .font(.system(size: 11.5, design: .monospaced))
                .foregroundStyle(isSelected ? AGTheme.textPrimary : AGTheme.textSecondary)
                .lineLimit(1)
                .truncationMode(.middle)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.trailing, 8)
                .agDelayedTooltip(fullTarget, delay: 2.0)

            Text(toolStatusLabel(tc))
                .font(.system(size: 11, weight: (isDenied || isErr) ? .medium : .regular))
                .foregroundStyle(
                    (isDenied || isErr)
                        ? AGTheme.red
                        : (isRunning ? AGTheme.blue : AGTheme.textMuted)
                )
                .frame(width: 48, alignment: .trailing)
        }
    }

    private func httpStatusColor(code: Int?, isBlocked: Bool, isPassthrough: Bool) -> Color {
        if isBlocked { return AGTheme.red }
        if isPassthrough { return AGTheme.textMuted }
        guard let c = code else { return AGTheme.red }
        if (200..<300).contains(c) { return AGTheme.mint }
        if (300..<400).contains(c) { return AGTheme.yellow }
        if c >= 400 { return AGTheme.red }
        return AGTheme.textMuted
    }

    private func tabularRequestRow(_ rq: RequestRow, indented: Bool) -> some View {
        let isBlocked = (rq.decision == "deny")
        let isPassthrough = (rq.decision == "passthrough" || rq.scheme == "connect-passthrough")
        let methodLabel = isPassthrough ? "TLS" : rq.method
        let statusColor = httpStatusColor(code: rq.statusCode, isBlocked: isBlocked, isPassthrough: isPassthrough)
        let isErrorStatus = isBlocked || (rq.statusCode ?? 500) >= 400

        let targetText: String = {
            if isPassthrough {
                return "\(rq.host):\(rq.port)"
            }
            let defaultPort = (rq.scheme == "https" || rq.scheme == "wss") ? 443 : 80
            let hp = (rq.port == defaultPort) ? rq.host : "\(rq.host):\(rq.port)"
            return "\(hp)\(rq.path)"
        }()
        let fullURLTooltip = isPassthrough
            ? "CONNECT \(rq.host):\(rq.port)"
            : "\(rq.method) \(rq.scheme)://\(targetText)"

        let statusText: String = {
            if isBlocked { return "\(rq.statusCode ?? 403)" }
            if isPassthrough { return "Tunnel" }
            if let code = rq.statusCode { return "\(code)" }
            return "Err"
        }()

        return HStack(spacing: 0) {
            ZStack {
                if isBlocked {
                    Circle()
                        .fill(AGTheme.red)
                        .frame(width: 6, height: 6)
                        .help("Blocked by L7 firewall policy")
                }
            }
            .frame(width: 14, alignment: .leading)

            Text(MacFormat.shortClockTime(rq.timestamp))
                .font(.system(size: 11, design: .monospaced).monospacedDigit())
                .foregroundStyle(AGTheme.textMuted)
                .frame(width: 66, alignment: .leading)

            if streamMode == .networkOnly {
                Text(methodLabel)
                    .font(.system(size: 11, weight: .semibold, design: .monospaced))
                    .foregroundStyle(isPassthrough ? AGTheme.textSecondary : AGTheme.cyan)
                    .frame(width: opColumnWidth, alignment: .leading)
            } else {
                Image(systemName: isPassthrough ? "lock" : "globe")
                    .font(.system(size: 11.5, weight: .medium))
                    .foregroundStyle(isPassthrough ? AGTheme.textSecondary : AGTheme.cyan)
                    .frame(width: opColumnWidth, alignment: .leading)
                    .help("\(methodLabel) request")
            }

            HStack(spacing: 5) {
                if streamMode == .fullTimeline {
                    if indented {
                        Text("↳")
                            .font(.system(size: 11))
                            .foregroundStyle(AGTheme.textMuted)
                    }
                    Text(methodLabel)
                        .font(.system(size: 11, weight: .semibold, design: .monospaced))
                        .foregroundStyle(isPassthrough ? AGTheme.textSecondary : AGTheme.cyan)
                }
                Text(targetText)
                    .font(.system(size: 11.5, design: .monospaced))
                    .foregroundStyle(AGTheme.textPrimary)
                    .lineLimit(1)
                    .truncationMode(.middle)

                if let binding = rq.credentialBinding, !binding.isEmpty {
                    HStack(spacing: 3) {
                        Image(systemName: "key.fill")
                            .font(.system(size: 8.5))
                        Text(binding)
                            .font(.system(size: 9.5, weight: .medium, design: .monospaced))
                    }
                    .foregroundStyle(AGTheme.mint)
                    .padding(.horizontal, 5)
                    .padding(.vertical, 1)
                    .background(RoundedRectangle(cornerRadius: 4).fill(AGTheme.mint.opacity(0.13)))
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.trailing, 8)
            .agDelayedTooltip(fullURLTooltip, delay: 2.0)

            Text(statusText)
                .font(.system(size: 11, weight: isErrorStatus ? .medium : .regular, design: .monospaced).monospacedDigit())
                .foregroundStyle(statusColor)
                .frame(width: 48, alignment: .trailing)
        }
    }

    private func tabularSSHEventRow(_ ev: SSHEventRow, indented: Bool) -> some View {
        let isDenied = (ev.decision == "deny")
        let label: String = {
            if ev.kind == "git-sign" {
                return "SSHSIG git commit (\(ev.keyFingerprint ?? "repo-key"))"
            }
            if ev.kind == "ssh-auth" {
                return "SSH auth → \(ev.remoteHost ?? "remote")"
            }
            return "ssh-agent \(ev.kind) (\(ev.reason ?? ev.decision))"
        }()

        return HStack(spacing: 0) {
            ZStack {
                if isDenied {
                    Circle().fill(AGTheme.red).frame(width: 6, height: 6)
                }
            }
            .frame(width: 14, alignment: .leading)

            Text(MacFormat.shortClockTime(ev.timestamp))
                .font(.system(size: 11, design: .monospaced).monospacedDigit())
                .foregroundStyle(AGTheme.textMuted)
                .frame(width: 66, alignment: .leading)

            Image(systemName: "key.radiowaves.forward.fill")
                .font(.system(size: 11.5, weight: .medium))
                .foregroundStyle(isDenied ? AGTheme.red : AGTheme.yellow)
                .frame(width: opColumnWidth, alignment: .leading)
                .help("Hardware-tapped ssh-agent event")

            HStack(spacing: 5) {
                if indented {
                    Text("↳")
                        .font(.system(size: 11))
                        .foregroundStyle(AGTheme.textMuted)
                }
                Text("SSH")
                    .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                    .foregroundStyle(AGTheme.yellow)
                Text(label)
                    .font(.system(size: 11.5, design: .monospaced))
                    .foregroundStyle(AGTheme.textPrimary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.trailing, 8)
            .agDelayedTooltip(label, delay: 2.0)

            Text(isDenied ? "Denied" : "Signed")
                .font(.system(size: 11, weight: isDenied ? .medium : .regular))
                .foregroundStyle(isDenied ? AGTheme.red : AGTheme.mint)
                .frame(width: 48, alignment: .trailing)
        }
    }

    private func tabularAlertRow(_ al: SecurityAlertRow, indented: Bool) -> some View {
        HStack(spacing: 0) {
            ZStack {
                Circle()
                    .fill(AGTheme.red)
                    .frame(width: 6, height: 6)
            }
            .frame(width: 14, alignment: .leading)

            Text(MacFormat.shortClockTime(al.timestamp))
                .font(.system(size: 11, design: .monospaced).monospacedDigit())
                .foregroundStyle(AGTheme.textMuted)
                .frame(width: 66, alignment: .leading)

            Image(systemName: "exclamationmark.shield.fill")
                .font(.system(size: 11.5, weight: .semibold))
                .foregroundStyle(AGTheme.red)
                .frame(width: opColumnWidth, alignment: .leading)

            HStack(spacing: 5) {
                if indented {
                    Text("↳")
                        .font(.system(size: 11))
                        .foregroundStyle(AGTheme.textMuted)
                }
                Text(al.severity)
                    .font(.system(size: 9.5, weight: .bold, design: .monospaced))
                    .foregroundStyle(AGTheme.red)
                    .padding(.horizontal, 4.5)
                    .padding(.vertical, 1)
                    .background(RoundedRectangle(cornerRadius: 3).fill(AGTheme.red.opacity(0.16)))
                Text(al.summary)
                    .font(.system(size: 11.5, weight: .medium, design: .monospaced))
                    .foregroundStyle(AGTheme.red)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.trailing, 8)
            .agDelayedTooltip(al.summary, delay: 2.0)

            Text("Alert")
                .font(.system(size: 11, weight: .semibold))
                .foregroundStyle(AGTheme.red)
                .frame(width: 48, alignment: .trailing)
        }
    }

    private func toolStatusLabel(_ tc: ToolCallRow) -> String {
        if tc.status == "denied" || tc.hookDecision == "deny" { return "Denied" }
        if tc.status == "error" { return "Error" }
        if tc.status == "running" { return "Running" }
        if tc.status == "ok" { return "" }
        return tc.status.capitalized
    }

    private func copyHeaderTargetWithFeedback(_ text: String) {
        MacFormat.copyToPasteboard(text)
        copyFeedbackGeneration &+= 1
        let gen = copyFeedbackGeneration
        copiedHeaderTarget = true
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.25) {
            if copyFeedbackGeneration == gen {
                copiedHeaderTarget = false
            }
        }
    }

    // MARK: - Right Detail Inspector Pane (395px)

    @ViewBuilder
    private var detailInspectorPane: some View {
        if let sel = selectedTimelineID {
            if sel.hasPrefix("rq:"),
               let idVal = Int64(sel.dropFirst(3)),
               let rq = state.requests.first(where: { $0.id == idVal }) {
                requestInspector(rq)
            } else if sel.hasPrefix("tc:") {
                let tcId = String(sel.dropFirst(3))
                if let tc = state.toolCalls.first(where: { $0.toolCallId == tcId }) {
                    toolInspector(tc)
                } else {
                    emptyInspector
                }
            } else if sel.hasPrefix("ssh:"),
                      let idVal = Int64(sel.dropFirst(4)),
                      let ev = state.sshEvents.first(where: { $0.id == idVal }) {
                sshInspector(ev)
            } else if sel.hasPrefix("al:"),
                      let idVal = Int64(sel.dropFirst(3)),
                      let al = state.securityAlerts.first(where: { $0.id == idVal }) {
                alertInspector(al)
            } else {
                emptyInspector
            }
        } else {
            emptyInspector
        }
    }

    private var emptyInspector: some View {
        VStack(spacing: 6) {
            Text("No Selection")
                .font(.system(size: 12.5, weight: .medium))
                .foregroundStyle(AGTheme.textSecondary)
            Text("Select a tool call, L7 request, SSH signature, or alert.")
                .font(.system(size: 11.5))
                .foregroundStyle(AGTheme.textMuted)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(AGTheme.inspectorBg)
    }

    private func requestInspector(_ rq: RequestRow) -> some View {
        let isPassthrough = (rq.decision == "passthrough" || rq.scheme == "connect-passthrough")
        let fullURL = isPassthrough
            ? "\(rq.host):\(rq.port)"
            : "\(rq.scheme)://\(rq.host)\((rq.port == 443 || rq.port == 80) ? "" : ":\(rq.port)")\(rq.path)"

        return VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 6) {
                HStack(alignment: .top, spacing: 6) {
                    if rq.decision == "deny" {
                        Circle()
                            .fill(AGTheme.red)
                            .frame(width: 7, height: 7)
                            .padding(.top, 5)
                    }
                    Text("\(isPassthrough ? "CONNECT" : rq.method)")
                        .font(.system(size: 12, weight: .semibold, design: .monospaced))
                        .foregroundStyle(AGTheme.cyan)
                    // IMPORTANT: No .textSelection(.enabled) on this header label so double-click copy works cleanly!
                    Text(fullURL)
                        .font(.system(size: 12, weight: .medium, design: .monospaced))
                        .foregroundStyle(AGTheme.textPrimary)
                        .lineLimit(3)
                        .truncationMode(.middle)
                        .contentShape(Rectangle())
                        .onTapGesture(count: 2) {
                            copyHeaderTargetWithFeedback(fullURL)
                        }
                        .contextMenu {
                            Button("Copy URL") {
                                copyHeaderTargetWithFeedback(fullURL)
                            }
                        }
                        .help("Double-click to copy URL")

                    Spacer(minLength: 4)

                    Button {
                        copyHeaderTargetWithFeedback(fullURL)
                    } label: {
                        HStack(spacing: 4) {
                            if copiedHeaderTarget {
                                Text("Copied")
                                    .font(.system(size: 10, weight: .medium))
                                    .foregroundStyle(AGTheme.mint)
                            }
                            Image(systemName: copiedHeaderTarget ? "checkmark" : "doc.on.doc")
                                .font(.system(size: 11))
                                .foregroundStyle(copiedHeaderTarget ? AGTheme.mint : AGTheme.textSecondary)
                        }
                    }
                    .buttonStyle(.borderless)
                    .help("Copy URL")
                }

                HStack(spacing: 6) {
                    if let code = rq.statusCode, !isPassthrough {
                        Text("HTTP \(code)")
                            .font(.system(size: 11, weight: .medium, design: .monospaced).monospacedDigit())
                            .foregroundStyle(httpStatusColor(code: code, isBlocked: rq.decision == "deny", isPassthrough: false))
                        Text("•")
                            .font(.system(size: 11))
                            .foregroundStyle(AGTheme.textMuted)
                    }
                    Text("\(MacFormat.humanDecision(rq.decision, source: rq.decisionSource)) • \(rq.durationMs) ms")
                        .font(.system(size: 11))
                        .foregroundStyle(rq.decision == "deny" ? AGTheme.red : AGTheme.textMuted)
                }

                if let binding = rq.credentialBinding, !binding.isEmpty {
                    HStack(spacing: 5) {
                        Image(systemName: "key.radiowaves.forward.fill")
                            .font(.system(size: 10))
                        Text("\(binding) → \(rq.host)")
                            .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                    }
                    .foregroundStyle(AGTheme.mint)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 3)
                    .background(RoundedRectangle(cornerRadius: 5).fill(AGTheme.mint.opacity(0.14)))
                }
            }
            .padding(14)

            AGPillTabs(
                items: RequestInspectorSection.allCases.map { ($0.rawValue, $0) },
                selection: $reqDetailSection
            )
            .padding(.horizontal, 14)
            .padding(.bottom, 10)

            Rectangle().fill(AGTheme.divider).frame(height: 1)

            ScrollView {
                switch reqDetailSection {
                case .summary:
                    requestSummarySection(rq)
                case .headers:
                    requestHeadersSection(rq)
                case .payload:
                    requestPayloadSection(rq)
                }
            }
        }
        .background(AGTheme.inspectorBg)
    }

    private func syncInspectorRuleBuilderForSelectedRequest() {
        inspectorShowCustomRule = false
        inspectorExpandBuilderWhenAllowed = false
        inspectorCustomSubdomains = false
        inspectorCustomRestrictPort = false
        inspectorCustomMethodMode = "current"

        guard let sel = selectedTimelineID,
              sel.hasPrefix("rq:"),
              let idVal = Int64(sel.dropFirst(3)),
              let rq = state.requests.first(where: { $0.id == idVal })
        else {
            inspectorPresetID = ""
            return
        }

        let presets = presetsForBlockedRequest(rq)
        let upperM = rq.method.uppercased()
        if (upperM == "GET" || upperM == "HEAD" || upperM == "CONNECT"),
           presets.contains(where: { $0.id == "all_gets_host" }) {
            inspectorPresetID = "all_gets_host"
        } else if presets.contains(where: { $0.id == "methods_host" }) {
            inspectorPresetID = "methods_host"
        } else {
            inspectorPresetID = presets.first?.id ?? "requested"
        }

        inspectorCustomHost = rq.host.lowercased()
        var cleanPath = rq.path.trimmingCharacters(in: .whitespacesAndNewlines)
        if let qIdx = cleanPath.firstIndex(of: "?") {
            cleanPath = String(cleanPath[..<qIdx])
        }
        inspectorCustomPath = (cleanPath.isEmpty || cleanPath == "/" || upperM == "CONNECT") ? "/**" : cleanPath
        let ws = (rq.workspacePath ?? rq.cwd ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        inspectorCustomScope = ws.isEmpty ? "session" : "workspace"
    }

    private func presetsForBlockedRequest(_ rq: RequestRow) -> [MatchGranularityOption] {
        let m = rq.method.uppercased() == "CONNECT" ? "GET" : rq.method.uppercased()
        let rawPath = rq.method.uppercased() == "CONNECT" ? "/**" : rq.path
        return MatchGranularityOption.buildPresets(
            hosts: [rq.host],
            port: rq.port,
            methods: [m],
            rawPath: rawPath,
            isHTTPPrompt: true
        )
    }

    private func formatRuleExpression(_ rule: PolicyRulePayload) -> String {
        let methodsText: String
        if rule.action.lowercased() == "passthrough" {
            methodsText = "TLS PASSTHROUGH"
        } else if let ms = rule.match.methods, !ms.isEmpty {
            methodsText = ms.map { $0.uppercased() }.joined(separator: ", ")
        } else {
            methodsText = "ANY"
        }
        let hostPart = rule.match.host.isEmpty ? "*" : rule.match.host
        let portPart = (rule.match.port ?? 0) > 0 ? ":\(rule.match.port!)" : ""
        let pathPart = rule.action.lowercased() == "passthrough" ? "" : (rule.match.path ?? "/**")
        return "[\(methodsText)]  \(hostPart)\(portPart)\(pathPart)"
    }

    private func trustWorkspaceForRule(_ rq: RequestRow, matched: ActiveRuleRow?) -> String? {
        if let ruleWS = matched?.rule.scope.workspace {
            let cleanRuleWS = AppState.cleanWorkspacePath(ruleWS)
            if !cleanRuleWS.isEmpty {
                return cleanRuleWS
            }
        }
        if let sk = matched?.rule.scope.sessionKey, !sk.isEmpty,
           let sess = state.sessions.first(where: { $0.sessionKey == sk }) {
            let cleanSessWS = AppState.cleanWorkspacePath(sess.workspacePath)
            if !cleanSessWS.isEmpty {
                return cleanSessWS
            }
        }
        let cleanReqWS = AppState.cleanWorkspacePath(rq.workspacePath ?? rq.cwd)
        return cleanReqWS.isEmpty ? nil : cleanReqWS
    }

    private func canNavigateRuleToProjectTrust(_ row: ActiveRuleRow?, rq: RequestRow) -> Bool {
        guard let row = row else { return false }
        let st = row.rule.scope.type.lowercased()
        guard st == "workspace" || st == "session" || st == "once" else { return false }
        return trustWorkspaceForRule(rq, matched: row) != nil
    }

    private func formatRuleScopeBadge(_ row: ActiveRuleRow) -> String {
        let st = row.rule.scope.type.lowercased()
        switch st {
        case "workspace":
            if let ws = row.rule.scope.workspace, !ws.isEmpty {
                return "PROJECT • \((ws as NSString).lastPathComponent)"
            }
            return "PROJECT"
        case "session":
            return "SESSION (EPHEMERAL)"
        case "once":
            return "ONCE (EPHEMERAL)"
        case "harness":
            return "HARNESS • \(row.rule.scope.harness ?? "")"
        default:
            return row.isEphemeral ? "EPHEMERAL" : "GLOBAL"
        }
    }

    @ViewBuilder
    private func matchedRuleInspectorCard(_ rq: RequestRow, matched: ActiveRuleRow?) -> some View {
        let isDeny = (rq.decision == "deny")
        if let row = matched {
            let accent = isDeny ? AGTheme.red : AGTheme.mint
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 6) {
                    Image(systemName: isDeny ? "xmark.shield.fill" : "checkmark.shield.fill")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(accent)
                    Text(isDeny ? "Blocked by Rule" : "Allowed by Rule")
                        .font(.system(size: 11.5, weight: .semibold))
                        .foregroundStyle(AGTheme.textPrimary)
                    Spacer()
                    Text(formatRuleScopeBadge(row))
                        .font(.system(size: 9.5, weight: .semibold, design: .monospaced))
                        .foregroundStyle(accent)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(RoundedRectangle(cornerRadius: 4).fill(accent.opacity(0.14)))
                }

                Text(formatRuleExpression(row.rule))
                    .font(.system(size: 11.5, weight: .medium, design: .monospaced))
                    .foregroundStyle(AGTheme.cyan)
                    .textSelection(.enabled)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 6)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(RoundedRectangle(cornerRadius: 5).fill(AGTheme.inspectorBg))
                    .overlay(RoundedRectangle(cornerRadius: 5).strokeBorder(AGTheme.divider, lineWidth: 1))

                if let rat = row.rule.rationale, !rat.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    Text(rat)
                        .font(.system(size: 11))
                        .foregroundStyle(AGTheme.textSecondary)
                        .fixedSize(horizontal: false, vertical: true)
                }

                HStack(spacing: 8) {
                    Text(row.rule.id)
                        .font(.system(size: 10.5, design: .monospaced))
                        .foregroundStyle(AGTheme.textMuted)
                        .textSelection(.enabled)

                    Spacer()

                    if canNavigateRuleToProjectTrust(row, rq: rq),
                       let targetWS = trustWorkspaceForRule(rq, matched: row) {
                        Button {
                            navigateToGrantInProjectTrust(rq: rq, grantId: row.rule.id, targetWS: targetWS)
                        } label: {
                            HStack(spacing: 3) {
                                Text("Project Trust")
                                Image(systemName: "arrow.up.right")
                                    .font(.system(size: 9))
                            }
                            .font(.system(size: 11, weight: .medium))
                            .foregroundStyle(AGTheme.blue)
                        }
                        .buttonStyle(.plain)
                    }

                    Button {
                        state.removeRule(ruleId: row.rule.id)
                    } label: {
                        Text("Revoke")
                            .font(.system(size: 11, weight: .medium))
                    }
                    .buttonStyle(AGDestructiveButtonStyle())
                }
            }
            .padding(10)
            .background(AGTheme.codeBg)
            .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 7, style: .continuous)
                    .strokeBorder(accent.opacity(0.38), lineWidth: 1)
            )
            .padding(.bottom, 10)
        } else if !isDeny {
            // Allowed without a persistent/active rule row (e.g. one-time "Once" approval or 5-min Permissive Audit mode)
            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 6) {
                    Image(systemName: "checkmark.shield")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(AGTheme.mint)
                    Text(MacFormat.humanDecision(rq.decision, source: rq.decisionSource))
                        .font(.system(size: 11.5, weight: .semibold))
                        .foregroundStyle(AGTheme.textPrimary)
                    Spacer()
                }
                if let rid = rq.matchedRuleId, !rid.isEmpty {
                    let isOnce = (rq.decisionSource == "prompt:allow_once" || rid.lowercased().hasPrefix("eph-once-"))
                    let isSession = (rq.decisionSource.contains("session") || rid.lowercased().hasPrefix("eph-session-"))
                    if isOnce {
                        Text("One-time ephemeral rule \(rid) was consumed by this request.")
                            .font(.system(size: 11))
                            .foregroundStyle(AGTheme.textMuted)
                    } else if isSession {
                        Text("Session-scoped rule \(rid) is no longer active (revoked or cleared on daemon restart).")
                            .font(.system(size: 11))
                            .foregroundStyle(AGTheme.textMuted)
                    } else {
                        Text("Rule \(rid) is no longer active (revoked).")
                            .font(.system(size: 11))
                            .foregroundStyle(AGTheme.textMuted)
                    }
                } else if rq.decisionSource.contains("bypass") || rq.decisionSource.contains("permissive") {
                    Text("Allowed while temporary Bypass mode was active (no persistent rule saved).")
                        .font(.system(size: 11))
                        .foregroundStyle(AGTheme.textMuted)
                }
            }
            .padding(10)
            .background(AGTheme.codeBg)
            .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 7, style: .continuous)
                    .strokeBorder(AGTheme.codeBorder, lineWidth: 1)
            )
            .padding(.bottom, 10)
        }
    }

    @ViewBuilder
    private func blockedAllowNextTimeCard(_ rq: RequestRow) -> some View {
        let nowAllowing = state.findCurrentlyAllowingRule(for: rq)
        let presets = presetsForBlockedRequest(rq)
        let effectiveSelectedID: String = {
            if presets.contains(where: { $0.id == inspectorPresetID }) {
                return inspectorPresetID
            }
            let upperM = rq.method.uppercased()
            if (upperM == "GET" || upperM == "HEAD" || upperM == "CONNECT"),
               presets.contains(where: { $0.id == "all_gets_host" }) {
                return "all_gets_host"
            }
            if presets.contains(where: { $0.id == "methods_host" }) {
                return "methods_host"
            }
            return presets.first?.id ?? "requested"
        }()
        let activePreset = presets.first(where: { $0.id == effectiveSelectedID }) ?? presets.first
        let reqWS = (rq.workspacePath ?? rq.cwd ?? "").trimmingCharacters(in: .whitespacesAndNewlines)

        VStack(alignment: .leading, spacing: 8) {
            if rq.decisionSource.contains("credential_exfiltration") {
                HStack(alignment: .top, spacing: 6) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.system(size: 11.5))
                        .foregroundStyle(AGTheme.red)
                        .padding(.top, 1)
                    Text("Blocked by Credential Exfiltration Tripwire (synthetic token sent to non-pinned host). Allowing L7 traffic will still block unpinned synthetic tokens unless pinned in Project Trust.")
                        .font(.system(size: 10.5))
                        .foregroundStyle(AGTheme.red)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(8)
                .background(RoundedRectangle(cornerRadius: 6).fill(AGTheme.red.opacity(0.10)))
                .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(AGTheme.red.opacity(0.32), lineWidth: 1))
            }

            if let liveRule = nowAllowing, !inspectorExpandBuilderWhenAllowed {
                VStack(alignment: .leading, spacing: 7) {
                    HStack(spacing: 6) {
                        Image(systemName: "checkmark.circle.fill")
                            .font(.system(size: 12.5))
                            .foregroundStyle(AGTheme.mint)
                        Text("Now Allowed for Next Time")
                            .font(.system(size: 11.5, weight: .semibold))
                            .foregroundStyle(AGTheme.mint)
                        Spacer()
                        Text(formatRuleScopeBadge(liveRule))
                            .font(.system(size: 9.5, weight: .semibold, design: .monospaced))
                            .foregroundStyle(AGTheme.mint)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(RoundedRectangle(cornerRadius: 4).fill(AGTheme.mint.opacity(0.14)))
                    }

                    Text(formatRuleExpression(liveRule.rule))
                        .font(.system(size: 11.5, weight: .medium, design: .monospaced))
                        .foregroundStyle(AGTheme.cyan)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 6)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(RoundedRectangle(cornerRadius: 5).fill(AGTheme.inspectorBg))
                        .overlay(RoundedRectangle(cornerRadius: 5).strokeBorder(AGTheme.divider, lineWidth: 1))

                    HStack(spacing: 8) {
                        Text(liveRule.rule.id)
                            .font(.system(size: 10.5, design: .monospaced))
                            .foregroundStyle(AGTheme.textMuted)
                        Spacer()
                        Button {
                            inspectorExpandBuilderWhenAllowed = true
                        } label: {
                            Text("Add Another…")
                                .font(.system(size: 11, weight: .medium))
                        }
                        .buttonStyle(AGSecondaryButtonStyle())

                        Button {
                            state.removeRule(ruleId: liveRule.rule.id)
                        } label: {
                            Text("Revoke")
                                .font(.system(size: 11, weight: .medium))
                        }
                        .buttonStyle(AGDestructiveButtonStyle())
                    }
                }
                .padding(10)
                .background(AGTheme.codeBg)
                .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 7, style: .continuous)
                        .strokeBorder(AGTheme.mint.opacity(0.42), lineWidth: 1)
                )
            } else {
                VStack(alignment: .leading, spacing: 8) {
                    HStack(spacing: 6) {
                        Image(systemName: "plus.shield.fill")
                            .font(.system(size: 12))
                            .foregroundStyle(AGTheme.blue)
                        Text("Allow for Next Time")
                            .font(.system(size: 11.5, weight: .semibold))
                            .foregroundStyle(AGTheme.textPrimary)
                        Spacer()
                        Button {
                            if !inspectorShowCustomRule && inspectorCustomHost.isEmpty {
                                inspectorCustomHost = rq.host.lowercased()
                            }
                            inspectorShowCustomRule.toggle()
                        } label: {
                            Text(inspectorShowCustomRule ? "Presets" : "Custom Rule…")
                                .font(.system(size: 10.5, weight: .medium))
                                .foregroundStyle(AGTheme.blue)
                                .padding(.horizontal, 7)
                                .padding(.vertical, 2.5)
                                .background(RoundedRectangle(cornerRadius: 5).fill(AGTheme.pillBg))
                                .overlay(RoundedRectangle(cornerRadius: 5).strokeBorder(AGTheme.selectedPillBorder, lineWidth: 1))
                        }
                        .buttonStyle(.plain)
                    }

                    if inspectorShowCustomRule {
                        VStack(alignment: .leading, spacing: 7) {
                            HStack(spacing: 6) {
                                Text("Scope")
                                    .font(.system(size: 11, weight: .medium))
                                    .foregroundStyle(AGTheme.textSecondary)
                                    .frame(width: 44, alignment: .trailing)
                                Picker("", selection: $inspectorCustomScope) {
                                    if !reqWS.isEmpty {
                                        Text("Project (\((reqWS as NSString).lastPathComponent))").tag("workspace")
                                    }
                                    Text("Current Session").tag("session")
                                    Text("Harness (\(rq.harness))").tag("harness")
                                    Text("Global Baseline").tag("global")
                                }
                                .labelsHidden()
                                .controlSize(.small)
                            }

                            HStack(alignment: .top, spacing: 6) {
                                Text("Host")
                                    .font(.system(size: 11, weight: .medium))
                                    .foregroundStyle(AGTheme.textSecondary)
                                    .frame(width: 44, alignment: .trailing)
                                    .padding(.top, 3)
                                VStack(alignment: .leading, spacing: 4) {
                                    TextField("Hostname", text: $inspectorCustomHost)
                                        .textFieldStyle(.roundedBorder)
                                        .controlSize(.small)
                                        .font(.system(size: 11, design: .monospaced))
                                    HStack(spacing: 10) {
                                        Toggle("Subdomains", isOn: $inspectorCustomSubdomains)
                                            .controlSize(.small)
                                            .font(.system(size: 10.5))
                                            .onChange(of: inspectorCustomSubdomains) { _, inc in
                                                let parts = rq.host.lowercased().split(separator: ".")
                                                if inc && parts.count >= 2 {
                                                    inspectorCustomHost = "*." + parts.suffix(parts.count - 1).joined(separator: ".")
                                                } else if !inc {
                                                    inspectorCustomHost = rq.host.lowercased()
                                                }
                                            }
                                        Toggle("Port \(rq.port)", isOn: $inspectorCustomRestrictPort)
                                            .controlSize(.small)
                                            .font(.system(size: 10.5))
                                    }
                                    .foregroundStyle(AGTheme.textSecondary)
                                }
                            }

                            HStack(spacing: 6) {
                                Text("Match")
                                    .font(.system(size: 11, weight: .medium))
                                    .foregroundStyle(AGTheme.textSecondary)
                                    .frame(width: 44, alignment: .trailing)
                                Picker("", selection: $inspectorCustomMethodMode) {
                                    let dispM = rq.method.uppercased() == "CONNECT" ? "GET" : rq.method.uppercased()
                                    Text("\(dispM) only").tag("current")
                                    Text("GET & HEAD").tag("get")
                                    Text("Any method").tag("any")
                                }
                                .labelsHidden()
                                .controlSize(.small)
                                .frame(width: 105)

                                TextField("/**", text: $inspectorCustomPath)
                                    .textFieldStyle(.roundedBorder)
                                    .controlSize(.small)
                                    .font(.system(size: 11, design: .monospaced))
                            }
                        }
                        .padding(8)
                        .background(RoundedRectangle(cornerRadius: 5).fill(AGTheme.inspectorBg))
                        .overlay(RoundedRectangle(cornerRadius: 5).strokeBorder(AGTheme.divider, lineWidth: 1))
                    } else {
                        VStack(spacing: 4) {
                            ForEach(presets) { opt in
                                AGFirstMousePresetRow(
                                    option: opt,
                                    isSelected: (activePreset?.id == opt.id),
                                    onSelect: {
                                        inspectorPresetID = opt.id
                                    }
                                )
                                .frame(height: 24)
                            }
                        }
                    }

                    HStack(spacing: 8) {
                        if nowAllowing != nil {
                            Button("Cancel") {
                                inspectorExpandBuilderWhenAllowed = false
                            }
                            .buttonStyle(AGSecondaryButtonStyle())
                        }
                        Spacer()

                        if inspectorShowCustomRule {
                            AGFirstMouseButton("Save Rule", role: .primary) {
                                commitInspectorRule(for: rq, preset: activePreset, targetScope: inspectorCustomScope, useCustomForm: true)
                            }
                            .fixedSize()
                        } else {
                            AGFirstMouseButton("Allow Session", role: .secondary) {
                                commitInspectorRule(for: rq, preset: activePreset, targetScope: "session", useCustomForm: false)
                            }
                            .fixedSize()

                            AGFirstMouseButton(reqWS.isEmpty ? "Save Global" : "Save to Project", role: .primary) {
                                commitInspectorRule(for: rq, preset: activePreset, targetScope: reqWS.isEmpty ? "global" : "workspace", useCustomForm: false)
                            }
                            .fixedSize()
                        }
                    }
                }
                .padding(10)
                .background(AGTheme.codeBg)
                .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 7, style: .continuous)
                        .strokeBorder(AGTheme.blue.opacity(0.38), lineWidth: 1)
                )
            }
        }
        .padding(.bottom, 10)
    }

    private func commitInspectorRule(
        for rq: RequestRow,
        preset: MatchGranularityOption?,
        targetScope: String,
        useCustomForm: Bool
    ) {
        let reqWS = (rq.workspacePath ?? rq.cwd ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let effScope = (targetScope == "workspace" && reqWS.isEmpty) ? "global" : targetScope

        let scopePayload = RuleScopePayload(
            type: effScope,
            harness: effScope == "harness" ? rq.harness : nil,
            workspace: (effScope == "workspace" || effScope == "session") && !reqWS.isEmpty ? reqWS : nil,
            sessionKey: effScope == "session" ? rq.sessionKey : nil
        )

        let matchPayload: RuleMatchPayload
        if useCustomForm {
            let trimmedHost = inspectorCustomHost.trimmingCharacters(in: .whitespacesAndNewlines)
            let dispM = rq.method.uppercased() == "CONNECT" ? "GET" : rq.method.uppercased()
            let methods: [String]?
            switch inspectorCustomMethodMode {
            case "current": methods = [dispM]
            case "get": methods = ["GET", "HEAD"]
            default: methods = nil
            }
            let rawP = inspectorCustomPath.trimmingCharacters(in: .whitespacesAndNewlines)
            matchPayload = RuleMatchPayload(
                host: trimmedHost.isEmpty ? rq.host.lowercased() : trimmedHost,
                port: inspectorCustomRestrictPort ? rq.port : nil,
                methods: methods,
                path: rawP.isEmpty ? "/**" : rawP
            )
        } else if let p = preset {
            matchPayload = RuleMatchPayload(
                host: (p.hostOverride ?? rq.host).lowercased(),
                port: p.portOverride,
                methods: p.methodsOverride,
                path: p.pathOverride
            )
        } else {
            let dispM = rq.method.uppercased() == "CONNECT" ? "GET" : rq.method.uppercased()
            matchPayload = RuleMatchPayload(
                host: rq.host.lowercased(),
                port: nil,
                methods: [dispM],
                path: "/**"
            )
        }

        let payload = CustomRulePayload(
            action: "allow",
            scope: scopePayload,
            match: matchPayload,
            rationale: "Allowed from Cagey Inspector",
            sourceToolCallId: rq.toolCallId,
            sourceSessionKey: rq.sessionKey
        )
        state.addRule(payload, workspacePath: reqWS.isEmpty ? nil : reqWS, sessionKey: rq.sessionKey)
        inspectorExpandBuilderWhenAllowed = false
    }

    private func requestSummarySection(_ rq: RequestRow) -> some View {
        let credHashes = MacFormat.parseStringArray(rq.credentialHashesJson)
        let sessionName = state.sessions.first(where: { $0.sessionKey == rq.sessionKey })?.displayName ?? rq.sessionKey
        let matchedRule = state.findMatchedRule(for: rq)

        return VStack(alignment: .leading, spacing: 0) {
            if rq.decision == "deny" {
                if matchedRule != nil {
                    matchedRuleInspectorCard(rq, matched: matchedRule)
                }
                blockedAllowNextTimeCard(rq)
            } else {
                matchedRuleInspectorCard(rq, matched: matchedRule)
            }

            inspectorKV("Timestamp", MacFormat.shortClockTime(rq.timestamp, includeMillis: true))
            inspectorKV("Policy", MacFormat.humanDecision(rq.decision, source: rq.decisionSource))
            if let ruleId = rq.matchedRuleId, !ruleId.isEmpty {
                HStack(alignment: .firstTextBaseline, spacing: 10) {
                    Text("Grant ID")
                        .font(.system(size: 11, weight: .medium))
                        .foregroundStyle(AGTheme.textMuted)
                        .frame(width: 88, alignment: .trailing)

                    if canNavigateRuleToProjectTrust(matchedRule, rq: rq),
                       let targetWS = trustWorkspaceForRule(rq, matched: matchedRule) {
                        Button {
                            navigateToGrantInProjectTrust(rq: rq, grantId: ruleId, targetWS: targetWS)
                        } label: {
                            HStack(spacing: 4) {
                                Text(ruleId)
                                    .font(.system(size: 11, design: .monospaced))
                                Image(systemName: "arrow.up.right")
                                    .font(.system(size: 9))
                            }
                            .foregroundStyle(AGTheme.blue)
                        }
                        .buttonStyle(.plain)
                    } else {
                        Text(ruleId)
                            .font(.system(size: 11.5, design: .monospaced))
                            .foregroundStyle(AGTheme.textSecondary)
                            .textSelection(.enabled)
                    }
                    Spacer()
                }
                .padding(.vertical, 4)
            }
            if let binding = rq.credentialBinding, !binding.isEmpty {
                inspectorKV("L7 Binding", "\(binding) → \(rq.host)", monospaced: true)
            }
            if !credHashes.isEmpty {
                inspectorKV(
                    "Fingerprint",
                    credHashes.map { "sha256:\($0)" }.joined(separator: ", "),
                    monospaced: true
                )
            }

            inspectorDivider()

            inspectorKV("Session", "\(sessionName) (\(rq.harness))")
            if let cid = rq.conversationId, !cid.isEmpty {
                inspectorKV("Conversation", cid, monospaced: true)
            }
            if let tid = rq.toolCallId, !tid.isEmpty {
                HStack(alignment: .firstTextBaseline, spacing: 10) {
                    Text("Triggered By")
                        .font(.system(size: 11, weight: .medium))
                        .foregroundStyle(AGTheme.textMuted)
                        .frame(width: 88, alignment: .trailing)

                    if let parentTC = state.toolCalls.first(where: { $0.toolCallId == tid }) {
                        Button {
                            streamMode = .fullTimeline
                            selectedTimelineID = "tc:\(tid)"
                        } label: {
                            HStack(spacing: 5) {
                                Image(systemName: AGToolIcon.symbol(for: parentTC.toolName))
                                    .font(.system(size: 10.5))
                                Text("\(parentTC.toolName) (\(tid))")
                                    .font(.system(size: 11, design: .monospaced))
                                Image(systemName: "arrow.up.right")
                                    .font(.system(size: 9))
                            }
                            .foregroundStyle(AGTheme.blue)
                        }
                        .buttonStyle(.plain)
                    } else {
                        Text(tid)
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundStyle(AGTheme.textPrimary)
                    }
                    Spacer()
                }
                .padding(.vertical, 6)
            }

            inspectorDivider()

            if let exe = rq.exePath, !exe.isEmpty {
                inspectorKV("Executable", "\(exe) (PID \(rq.pid.map(String.init) ?? "—"))", monospaced: true)
            }
            if let argv = rq.argvJson, !argv.isEmpty {
                inspectorKV("Command", MacFormat.formatArgv(argv), monospaced: true)
            }
            if let cwd = rq.cwd ?? rq.workspacePath, !cwd.isEmpty {
                inspectorKV("Directory", MacFormat.tildePath(cwd), monospaced: true)
            }
            if let err = rq.errorText, !err.isEmpty {
                inspectorDivider()
                inspectorKV("Error", err, monospaced: true)
            }
        }
        .padding(14)
    }

    private func requestHeadersSection(_ rq: RequestRow) -> some View {
        let reqPairs = MacFormat.parseHeaderPairs(rq.reqHeadersJson)
        let respPairs = MacFormat.parseHeaderPairs(rq.respHeadersJson)

        return VStack(alignment: .leading, spacing: 16) {
            headerTableBlock(title: "Request Headers (\(reqPairs.count))", pairs: reqPairs)
            headerTableBlock(title: "Response Headers (\(respPairs.count))", pairs: respPairs)
        }
        .padding(14)
    }

    private func headerTableBlock(title: String, pairs: [(name: String, value: String)]) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title)
                .font(.system(size: 11, weight: .semibold))
                .foregroundStyle(AGTheme.textSecondary)

            if pairs.isEmpty {
                Text("None")
                    .font(.system(size: 11.5))
                    .foregroundStyle(AGTheme.textMuted)
            } else {
                VStack(spacing: 0) {
                    ForEach(Array(pairs.enumerated()), id: \.offset) { idx, pair in
                        HStack(alignment: .top, spacing: 8) {
                            Text(pair.name)
                                .font(.system(size: 11, weight: .medium, design: .monospaced))
                                .foregroundStyle(AGTheme.cyan)
                                .frame(width: 122, alignment: .leading)
                                .textSelection(.enabled)

                            Text(pair.value)
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(AGTheme.textPrimary)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .textSelection(.enabled)
                        }
                        .padding(.horizontal, 8)
                        .padding(.vertical, 5)
                        .background(idx % 2 == 1 ? Color.white.opacity(0.02) : Color.clear)
                    }
                }
                .background(AGTheme.codeBg)
                .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 6, style: .continuous)
                        .strokeBorder(AGTheme.codeBorder, lineWidth: 1)
                )
            }
        }
    }

    private func requestPayloadSection(_ rq: RequestRow) -> some View {
        VStack(alignment: .leading, spacing: 16) {
            payloadBlock(
                title: "Request Body",
                sizeBytes: rq.reqSizeBytes,
                body: rq.reqBody,
                truncated: rq.reqBodyTruncated,
                omitted: rq.reqBodyOmitted
            )
            payloadBlock(
                title: "Response Body",
                sizeBytes: rq.respSizeBytes,
                body: rq.respBody,
                truncated: rq.respBodyTruncated,
                omitted: rq.respBodyOmitted
            )
        }
        .padding(14)
    }

    private func payloadBlock(
        title: String,
        sizeBytes: Int64,
        body: String?,
        truncated: Bool,
        omitted: String?
    ) -> some View {
        let formatted = MacFormat.prettyBody(body)
        return VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("\(title) (\(sizeBytes) B)")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(AGTheme.textSecondary)
                if truncated {
                    Text("• Truncated at 256 KB")
                        .font(.system(size: 10.5))
                        .foregroundStyle(AGTheme.yellow)
                }
                Spacer()
                if let txt = formatted, !txt.isEmpty {
                    Button {
                        MacFormat.copyToPasteboard(txt)
                    } label: {
                        Label("Copy", systemImage: "doc.on.doc")
                            .font(.system(size: 11))
                            .foregroundStyle(AGTheme.blue)
                    }
                    .buttonStyle(.borderless)
                }
            }

            if let txt = formatted, !txt.isEmpty {
                Text(txt)
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(AGTheme.textPrimary)
                    .textSelection(.enabled)
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(AGTheme.codeBg)
                    .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 6, style: .continuous)
                            .strokeBorder(AGTheme.codeBorder, lineWidth: 1)
                    )
            } else if let reason = omitted, !reason.isEmpty {
                Text("Not captured (\(reason.replacingOccurrences(of: "_", with: " ")))")
                    .font(.system(size: 11.5))
                    .foregroundStyle(AGTheme.textMuted)
            } else {
                Text("Empty")
                    .font(.system(size: 11.5))
                    .foregroundStyle(AGTheme.textMuted)
            }
        }
    }

    // MARK: - Tool Call Inspector

    private func toolInspector(_ tc: ToolCallRow) -> some View {
        let childReqs = state.requests.filter { $0.toolCallId == tc.toolCallId }
        let childSSH = state.sshEvents.filter { $0.toolCallId == tc.toolCallId }
        let childCount = childReqs.count + childSSH.count
        let isDenied = (tc.status == "denied" || tc.hookDecision == "deny")

        return VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 7) {
                    if isDenied || tc.status == "error" {
                        Circle().fill(AGTheme.red).frame(width: 7, height: 7)
                    } else if tc.hostExec {
                        Circle().fill(AGTheme.yellow).frame(width: 7, height: 7)
                    }
                    Image(systemName: AGToolIcon.symbol(for: tc.toolName))
                        .font(.system(size: 12.5, weight: .medium))
                        .foregroundStyle(AGTheme.blue)
                    Text(tc.toolName)
                        .font(.system(size: 13, weight: .semibold, design: .monospaced))
                        .foregroundStyle(AGTheme.textPrimary)
                    Spacer()
                    if let summary = tc.targetSummary, !summary.isEmpty {
                        Button {
                            copyHeaderTargetWithFeedback(summary)
                        } label: {
                            HStack(spacing: 4) {
                                if copiedHeaderTarget {
                                    Text("Copied")
                                        .font(.system(size: 10, weight: .medium))
                                        .foregroundStyle(AGTheme.mint)
                                }
                                Image(systemName: copiedHeaderTarget ? "checkmark" : "doc.on.doc")
                                    .font(.system(size: 11))
                                    .foregroundStyle(copiedHeaderTarget ? AGTheme.mint : AGTheme.textSecondary)
                            }
                        }
                        .buttonStyle(.borderless)
                        .help("Copy path or command")
                    }
                }
                if let summary = tc.targetSummary, !summary.isEmpty {
                    Text(MacFormat.tildePath(summary))
                        .font(.system(size: 11.5, design: .monospaced))
                        .foregroundStyle(AGTheme.textSecondary)
                        .lineLimit(2)
                        .truncationMode(.middle)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .contentShape(Rectangle())
                        .onTapGesture(count: 2) {
                            copyHeaderTargetWithFeedback(summary)
                        }
                        .contextMenu {
                            Button("Copy") {
                                copyHeaderTargetWithFeedback(summary)
                            }
                        }
                        .help("Double-click to copy")
                }
            }
            .padding(14)

            AGPillTabs(
                items: [
                    ("Summary", ToolInspectorSection.summary),
                    ("Arguments", ToolInspectorSection.arguments),
                    ("Events (\(childCount))", ToolInspectorSection.requests)
                ],
                selection: $toolDetailSection
            )
            .padding(.horizontal, 14)
            .padding(.bottom, 10)

            Rectangle().fill(AGTheme.divider).frame(height: 1)

            ScrollView {
                switch toolDetailSection {
                case .summary:
                    VStack(alignment: .leading, spacing: 0) {
                        inspectorKV("Started", MacFormat.shortClockTime(tc.startedAt, includeMillis: true))
                        inspectorKV("Harness", tc.harness)
                        inspectorKV("Status", tc.status.capitalized)
                        inspectorKV("Hook Gate", tc.hookDecision)
                        inspectorKV(
                            "Containment",
                            tc.hostExec ? "Promoted Host Command" : "macOS Seatbelt (cagey exec)"
                        )
                        if tc.bypassStripped {
                            inspectorKV("Bypass Flag", "Stripped & enforced in cagey exec")
                        }
                        if let reason = tc.hookReason, !reason.isEmpty {
                            inspectorKV("Reason", reason)
                        }
                        if let ms = tc.durationMs {
                            inspectorKV("Duration", "\(ms) ms")
                        }
                        inspectorDivider()
                        inspectorKV("Tool Call ID", tc.toolCallId, monospaced: true)
                        if let cid = tc.conversationId, !cid.isEmpty {
                            inspectorKV("Conversation", cid, monospaced: true)
                        }
                        if let model = tc.modelName, !model.isEmpty {
                            inspectorKV("Model", model)
                        }
                        if let cwd = tc.cwd ?? tc.workspacePath, !cwd.isEmpty {
                            inspectorKV("Directory", MacFormat.tildePath(cwd), monospaced: true)
                        }
                        if let err = tc.errorText, !err.isEmpty {
                            inspectorDivider()
                            inspectorKV("Error", err, monospaced: true)
                        }
                    }
                    .padding(14)

                case .arguments:
                    VStack(alignment: .leading, spacing: 6) {
                        let prettyArgs = MacFormat.prettyBody(tc.argsJson) ?? tc.argsJson ?? "{}"
                        HStack {
                            Text("Sanitized Arguments")
                                .font(.system(size: 11, weight: .semibold))
                                .foregroundStyle(AGTheme.textSecondary)
                            Spacer()
                            Button {
                                MacFormat.copyToPasteboard(prettyArgs)
                            } label: {
                                Label("Copy", systemImage: "doc.on.doc")
                                    .font(.system(size: 11))
                                    .foregroundStyle(AGTheme.blue)
                            }
                            .buttonStyle(.borderless)
                        }
                        Text(prettyArgs)
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundStyle(AGTheme.textPrimary)
                            .textSelection(.enabled)
                            .padding(10)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(AGTheme.codeBg)
                            .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
                            .overlay(
                                RoundedRectangle(cornerRadius: 6, style: .continuous)
                                    .strokeBorder(AGTheme.codeBorder, lineWidth: 1)
                            )
                    }
                    .padding(14)

                case .requests:
                    if childCount == 0 {
                        Text("No outbound network requests or ssh-agent events were linked to this tool call.")
                            .font(.system(size: 11.5))
                            .foregroundStyle(AGTheme.textMuted)
                            .padding(18)
                    } else {
                        VStack(spacing: 0) {
                            ForEach(childReqs) { rq in
                                Button {
                                    selectedTimelineID = "rq:\(rq.id)"
                                } label: {
                                    HStack {
                                        if rq.decision == "deny" {
                                            Circle().fill(AGTheme.red).frame(width: 6, height: 6)
                                        }
                                        Text(rq.method)
                                            .font(.system(size: 11, weight: .semibold, design: .monospaced))
                                            .foregroundStyle(AGTheme.cyan)
                                            .frame(width: 44, alignment: .leading)
                                        Text("\(rq.host)\(rq.path)")
                                            .font(.system(size: 11, design: .monospaced))
                                            .foregroundStyle(AGTheme.textPrimary)
                                            .lineLimit(1)
                                            .truncationMode(.middle)
                                        Spacer()
                                        if let code = rq.statusCode {
                                            Text("\(code)")
                                                .font(.system(size: 11, design: .monospaced).monospacedDigit())
                                                .foregroundStyle(httpStatusColor(code: code, isBlocked: rq.decision == "deny", isPassthrough: rq.decision == "passthrough"))
                                        }
                                        Image(systemName: "chevron.right")
                                            .font(.system(size: 10))
                                            .foregroundStyle(AGTheme.textMuted)
                                    }
                                    .padding(.horizontal, 12)
                                    .padding(.vertical, 8)
                                    .contentShape(Rectangle())
                                }
                                .buttonStyle(.plain)
                                Rectangle().fill(AGTheme.divider).frame(height: 1)
                            }
                            ForEach(childSSH) { se in
                                Button {
                                    selectedTimelineID = "ssh:\(se.id)"
                                } label: {
                                    HStack {
                                        Image(systemName: "key.radiowaves.forward.fill")
                                            .font(.system(size: 10.5))
                                            .foregroundStyle(AGTheme.yellow)
                                        Text("SSHSIG (\(se.kind))")
                                            .font(.system(size: 11, design: .monospaced))
                                            .foregroundStyle(AGTheme.textPrimary)
                                        Spacer()
                                        Text(se.decision == "deny" ? "Denied" : "Signed")
                                            .font(.system(size: 11))
                                            .foregroundStyle(se.decision == "deny" ? AGTheme.red : AGTheme.mint)
                                    }
                                    .padding(.horizontal, 12)
                                    .padding(.vertical, 8)
                                }
                                .buttonStyle(.plain)
                                Rectangle().fill(AGTheme.divider).frame(height: 1)
                            }
                        }
                    }
                }
            }
        }
        .background(AGTheme.inspectorBg)
    }

    // MARK: - SSH Event Inspector

    private func sshInspector(_ ev: SSHEventRow) -> some View {
        let isDenied = (ev.decision == "deny")
        return VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 8) {
                    Image(systemName: "key.radiowaves.forward.fill")
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundStyle(isDenied ? AGTheme.red : AGTheme.yellow)
                    Text(ev.kind == "git-sign" ? "Git Commit Signature (SSHSIG)" : "Filtered ssh-agent Event")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(AGTheme.textPrimary)
                    Spacer()
                }
                Text("\(ev.decision == "deny" ? "Rejected" : "Hardware-tapped & signed") • \(ev.durationMs) ms")
                    .font(.system(size: 11))
                    .foregroundStyle(isDenied ? AGTheme.red : AGTheme.mint)
            }
            .padding(14)

            Rectangle().fill(AGTheme.divider).frame(height: 1)

            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    inspectorKV("Timestamp", MacFormat.shortClockTime(ev.timestamp, includeMillis: true))
                    inspectorKV("Event Kind", ev.kind, monospaced: true)
                    inspectorKV("Decision", ev.decision.capitalized)
                    if let ns = ev.namespace, !ns.isEmpty {
                        inspectorKV("Namespace", ns, monospaced: true)
                    }
                    if let fp = ev.keyFingerprint, !fp.isEmpty {
                        inspectorKV("Signing Key", fp, monospaced: true)
                    }
                    if let host = ev.remoteHost, !host.isEmpty {
                        inspectorKV("Remote Host", "\(host):\(ev.remotePort ?? 22)", monospaced: true)
                    }
                    if let reason = ev.reason, !reason.isEmpty {
                        inspectorKV("Detail", reason)
                    }
                    inspectorDivider()
                    inspectorKV("Harness", ev.harness)
                    inspectorKV("Session", ev.sessionKey, monospaced: true)
                    if let ws = ev.workspacePath, !ws.isEmpty {
                        inspectorKV("Workspace", MacFormat.tildePath(ws), monospaced: true)
                    }
                }
                .padding(14)
            }
        }
        .background(AGTheme.inspectorBg)
    }

    // MARK: - Security Alert Inspector

    private func alertInspector(_ al: SecurityAlertRow) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 7) {
                    Image(systemName: "exclamationmark.shield.fill")
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(AGTheme.red)
                    Text(al.severity)
                        .font(.system(size: 10, weight: .bold, design: .monospaced))
                        .foregroundStyle(AGTheme.red)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(RoundedRectangle(cornerRadius: 4).fill(AGTheme.red.opacity(0.18)))
                    Text(al.kind.replacingOccurrences(of: "_", with: " ").capitalized)
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(AGTheme.textPrimary)
                    Spacer()
                }
                Text(al.summary)
                    .font(.system(size: 12))
                    .foregroundStyle(AGTheme.textPrimary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(14)
            .background(AGTheme.red.opacity(0.08))

            Rectangle().fill(AGTheme.red.opacity(0.32)).frame(height: 1)

            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    inspectorKV("Timestamp", MacFormat.shortClockTime(al.timestamp, includeMillis: true))
                    inspectorKV("Outcome", "Blocked HTTP 403 (real secret never swapped)")
                    if let host = al.targetHost, !host.isEmpty {
                        inspectorKV("Target Host", host, monospaced: true)
                    }
                    if let bind = al.bindingId, !bind.isEmpty {
                        inspectorKV("Binding", bind, monospaced: true)
                    }
                    inspectorKV("Harness", al.harness)
                    inspectorKV("Session", al.sessionKey, monospaced: true)
                    if let ws = al.workspacePath, !ws.isEmpty {
                        inspectorKV("Workspace", MacFormat.tildePath(ws), monospaced: true)
                    }

                    if let rawDetail = al.detailJson,
                       let pretty = MacFormat.prettyBody(rawDetail),
                       !pretty.isEmpty {
                        inspectorDivider()
                        VStack(alignment: .leading, spacing: 6) {
                            Text("Forensic Alert Payload")
                                .font(.system(size: 11, weight: .semibold))
                                .foregroundStyle(AGTheme.textSecondary)
                            Text(pretty)
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(AGTheme.textPrimary)
                                .textSelection(.enabled)
                                .padding(10)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(AGTheme.codeBg)
                                .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
                                .overlay(
                                    RoundedRectangle(cornerRadius: 6, style: .continuous)
                                        .strokeBorder(AGTheme.red.opacity(0.35), lineWidth: 1)
                                )
                        }
                        .padding(.top, 4)
                    }
                }
                .padding(14)
            }
        }
        .background(AGTheme.inspectorBg)
    }

    private func inspectorKV(_ label: String, _ value: String, monospaced: Bool = false) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Text(label)
                .font(.system(size: 11, weight: .medium))
                .foregroundStyle(AGTheme.textMuted)
                .frame(width: 88, alignment: .trailing)

            Text(value)
                .font(monospaced ? .system(size: 11, design: .monospaced) : .system(size: 11.5))
                .foregroundStyle(AGTheme.textPrimary)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(.vertical, 4)
    }

    private func inspectorDivider() -> some View {
        Rectangle()
            .fill(AGTheme.divider)
            .frame(height: 1)
            .padding(.vertical, 6)
    }

    private func sessionLabelSheet(_ sess: SessionRow) -> some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Set Custom Session Label")
                .font(.system(size: 13.5, weight: .semibold))
                .foregroundStyle(AGTheme.textPrimary)

            TextField("Custom display label", text: $labelDraft)
                .textFieldStyle(.roundedBorder)

            HStack {
                Button("Clear Label") {
                    state.setSessionLabel(sessionKey: sess.sessionKey, label: "")
                    editingSession = nil
                }
                Spacer()
                Button("Cancel") {
                    editingSession = nil
                }
                Button("Save") {
                    state.setSessionLabel(sessionKey: sess.sessionKey, label: labelDraft)
                    editingSession = nil
                }
                .buttonStyle(AGPrimaryButtonStyle())
            }
        }
        .padding(18)
        .frame(width: 340)
        .background(AGTheme.inspectorBg)
    }
}
