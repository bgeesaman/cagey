import SwiftUI

public struct AGProjectModeMenu: View {
    @ObservedObject public var state: AppState
    public let workspacePath: String

    public init(state: AppState, workspacePath: String) {
        self.state = state
        self.workspacePath = workspacePath
    }

    private var status: (mode: String, bypassExpiresAt: String?, lockedByParent: String?) {
        state.projectModeStatus(for: workspacePath)
    }

    private var symbolName: String {
        switch status.mode {
        case "learning": return "sparkles"
        case "lockdown": return "xmark.shield.fill"
        case "bypass": return "clock.badge.exclamationmark"
        default: return "checkmark.shield.fill"
        }
    }

    private var accentColor: Color {
        switch status.mode {
        case "learning": return AGTheme.cyan
        case "lockdown": return AGTheme.red
        case "bypass": return AGTheme.yellow
        default: return AGTheme.mint
        }
    }

    public var body: some View {
        let st = status
        let badge = state.projectModeBadgeText(for: workspacePath)

        Menu {
            if state.globalMode != "active" {
                Text("Global override active: \(state.globalModeBadgeText)")
                Divider()
            }
            if let lockedParent = st.lockedByParent {
                Text("Locked by parent \((lockedParent as NSString).lastPathComponent)")
                Divider()
            }

            Button {
                state.setProjectMode(workspacePath: workspacePath, mode: "steady")
            } label: {
                Label("Steady (Block Unlisted)", systemImage: st.mode == "steady" ? "checkmark" : "checkmark.shield")
            }
            .disabled(st.lockedByParent != nil)

            Button {
                state.setProjectMode(workspacePath: workspacePath, mode: "learning")
            } label: {
                Label("Learning (Ask on Unlisted)", systemImage: st.mode == "learning" ? "checkmark" : "sparkles")
            }
            .disabled(st.lockedByParent != nil)

            Button {
                state.setProjectMode(workspacePath: workspacePath, mode: "lockdown")
            } label: {
                Label("Lockdown (Block Project)", systemImage: st.mode == "lockdown" ? "checkmark" : "xmark.shield")
            }

            Divider()

            if st.mode == "bypass" {
                Button {
                    state.endProjectBypass(workspacePath: workspacePath)
                } label: {
                    Label("End Project Bypass Now", systemImage: "stop.circle")
                }
            }

            Menu("Bypass (Allow All)") {
                ForEach(AppState.bypassPresetMinutes, id: \.self) { mins in
                    let suffix = (mins == state.bypassDefaultMinutes) ? " (Default)" : ""
                    Button("\(mins) minutes\(suffix)") {
                        state.setProjectBypass(workspacePath: workspacePath, minutes: mins)
                    }
                }
            }
            .disabled(st.lockedByParent != nil)
        } label: {
            HStack(spacing: 5) {
                Image(systemName: symbolName)
                    .font(.system(size: 10.5, weight: .semibold))
                    .foregroundStyle(accentColor)
                Text(badge)
                    .font(.system(size: 10.5, weight: .medium).monospacedDigit())
                    .foregroundStyle(AGTheme.textPrimary)
                Image(systemName: "chevron.down")
                    .font(.system(size: 8.5, weight: .semibold))
                    .foregroundStyle(AGTheme.textMuted)
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 3.5)
            .background(RoundedRectangle(cornerRadius: 5).fill(accentColor.opacity(0.12)))
            .overlay(RoundedRectangle(cornerRadius: 5).strokeBorder(accentColor.opacity(0.32), lineWidth: 1))
        }
        .menuStyle(.borderlessButton)
        .fixedSize()
        .help("Change operating mode for \((workspacePath as NSString).lastPathComponent)")
    }
}

private enum SelectedTrustGrantItem: Equatable {
    case networkRule(PolicyRulePayload, isSessionEphemeral: Bool)
    case mount(MountGrantModel)
    case localhost(LocalhostGrantModel)
    case dotenvFile(DotenvFileGrantModel)
    case mcpTool(MCPToolGrantModel)
    case credential(CredentialBindingModel)
    case sshHost(SSHHostGrantModel)
    case hostCommand(HostCommandGrantModel)

    var id: String {
        switch self {
        case .networkRule(let r, _): return r.id
        case .mount(let m): return m.id
        case .localhost(let l): return l.id
        case .dotenvFile(let d): return d.id
        case .mcpTool(let m): return m.id
        case .credential(let c): return c.id
        case .sshHost(let s): return s.id
        case .hostCommand(let h): return h.id
        }
    }
}

public struct TrustView: View {
    @ObservedObject public var state: AppState
    public let sessionWorkspacePath: String?
    public let searchQuery: String
    public let onJumpToTimeline: ((String, String?, StreamMode) -> Void)?

    @State private var manualWorkspacePath: String?
    @State private var selectedGrantID: String?
    @State private var envVarDraft: String = "STRIPE_API_KEY"
    @State private var dotenvFileDraft: String = ".env"
    @State private var pinnedHostDraft: String = "api.stripe.com"
    @State private var confirmReset: Bool = false
    @State private var copiedWorkspacePath: Bool = false
    @State private var copyGen: UInt64 = 0

    public init(
        state: AppState,
        sessionWorkspacePath: String?,
        searchQuery: String = "",
        onJumpToTimeline: ((String, String?, StreamMode) -> Void)? = nil
    ) {
        self.state = state
        self.sessionWorkspacePath = sessionWorkspacePath
        self.searchQuery = searchQuery
        self.onJumpToTimeline = onJumpToTimeline
    }

    private static func cleanPath(_ raw: String?) -> String {
        guard let s = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !s.isEmpty else {
            return ""
        }
        let std = (s as NSString).standardizingPath
        if std.count > 1 && std.hasSuffix("/") {
            return String(std.dropLast())
        }
        return std
    }

    private var availableWorkspaces: [String] {
        var seen: Set<String> = []
        var list: [String] = []
        for p in state.projects {
            let cp = Self.cleanPath(p.workspacePath)
            if !cp.isEmpty && !seen.contains(cp) {
                seen.insert(cp)
                list.append(cp)
            }
        }
        for s in state.sessions {
            let cp = Self.cleanPath(s.workspacePath)
            if !cp.isEmpty && !seen.contains(cp) {
                seen.insert(cp)
                list.append(cp)
            }
        }
        for row in state.activeRules where row.isEphemeral {
            let cp = Self.cleanPath(row.rule.scope.workspace)
            if !cp.isEmpty && !seen.contains(cp) {
                seen.insert(cp)
                list.append(cp)
            }
        }
        let focused = Self.cleanPath(state.focusedTrustWorkspacePath)
        if !focused.isEmpty && !seen.contains(focused) {
            seen.insert(focused)
            list.append(focused)
        }
        return list
    }

    /// Returns active in-memory per-session (or one-time) L7 network rules belonging to `workspacePath`.
    private func ephemeralSessionNetworkRules(for workspacePath: String) -> [PolicyRulePayload] {
        let ws = Self.cleanPath(workspacePath)
        guard !ws.isEmpty else { return [] }
        var out: [PolicyRulePayload] = []
        for row in state.activeRules where row.isEphemeral {
            let st = row.rule.scope.type.lowercased()
            guard st == "session" || st == "once" else { continue }
            let ruleWS = Self.cleanPath(row.rule.scope.workspace)
            if !ruleWS.isEmpty {
                if ruleWS == ws || ws.hasPrefix(ruleWS + "/") {
                    out.append(row.rule)
                }
                continue
            }
            if let sk = row.rule.scope.sessionKey, !sk.isEmpty,
               let sess = state.sessions.first(where: { $0.sessionKey == sk }),
               Self.cleanPath(sess.workspacePath) == ws {
                out.append(row.rule)
            }
        }
        return out
    }

    private func formatSessionOwnerLabel(_ rule: PolicyRulePayload) -> String {
        guard let sk = rule.scope.sessionKey?.trimmingCharacters(in: .whitespacesAndNewlines), !sk.isEmpty else {
            return "active session"
        }
        if let sess = state.sessions.first(where: { $0.sessionKey == sk }) {
            return "\(sess.harness) • \(sess.displayName)"
        }
        if let range = sk.range(of: ":conv:") {
            let h = String(sk[..<range.lowerBound])
            let cid = String(sk[range.upperBound...])
            return "\(h) • \(String(cid.prefix(8)))"
        }
        return sk
    }

    private var effectiveWorkspacePath: String? {
        let focused = Self.cleanPath(state.focusedTrustWorkspacePath)
        if !focused.isEmpty, availableWorkspaces.contains(focused) {
            return focused
        }
        let locked = Self.cleanPath(sessionWorkspacePath)
        if !locked.isEmpty {
            return locked
        }
        if let manual = manualWorkspacePath, !manual.isEmpty, availableWorkspaces.contains(manual) {
            return manual
        }
        return availableWorkspaces.first
    }

    private var activeProfile: ProjectProfileModel? {
        guard let ws = effectiveWorkspacePath else {
            return state.projects.first
        }
        if let exact = state.projects.first(where: { Self.cleanPath($0.workspacePath) == ws }) {
            return exact
        }
        return ProjectProfileModel(
            workspaceId: "\((ws as NSString).lastPathComponent)-zerotrust",
            workspacePath: ws
        )
    }

    private func resolveSelectedGrant(in profile: ProjectProfileModel) -> SelectedTrustGrantItem? {
        guard let gid = selectedGrantID, !gid.isEmpty else { return nil }
        if let nr = (profile.networkRules ?? []).first(where: { $0.id == gid }) {
            return .networkRule(nr, isSessionEphemeral: false)
        }
        if let sr = ephemeralSessionNetworkRules(for: profile.workspacePath).first(where: { $0.id == gid }) {
            return .networkRule(sr, isSessionEphemeral: true)
        }
        if let m = (profile.filesystemMounts ?? []).first(where: { $0.id == gid }) {
            return .mount(m)
        }
        if let lh = profile.localhost, lh.id == gid {
            return .localhost(lh)
        }
        if let df = (profile.dotenvPolicy?.directFiles ?? []).first(where: { $0.id == gid }) {
            return .dotenvFile(df)
        }
        if let mcp = (profile.allowedMcpTools ?? []).first(where: { $0.id == gid }) {
            return .mcpTool(mcp)
        }
        if let cb = (profile.credentialBindings ?? []).first(where: { $0.id == gid }) {
            return .credential(cb)
        }
        if let sh = (profile.sshHosts ?? []).first(where: { $0.id == gid }) {
            return .sshHost(sh)
        }
        if let hc = (profile.hostCommands ?? []).first(where: { $0.id == gid }) {
            return .hostCommand(hc)
        }
        return nil
    }

    private func toggleGrantSelection(_ grantId: String) {
        if selectedGrantID == grantId {
            selectedGrantID = nil
        } else {
            selectedGrantID = grantId
        }
    }

    private func matchesSearch(_ fields: String?...) -> Bool {
        let q = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return true }
        return fields.compactMap { $0?.lowercased() }.contains { $0.contains(q) }
    }

    public var body: some View {
        HStack(spacing: 0) {
            centerCategoriesPane
                .frame(minWidth: 560, maxWidth: .infinity)

            Rectangle()
                .fill(AGTheme.divider)
                .frame(width: 1)

            rightDetailOrProjectSummaryPane
                .frame(width: 395)
        }
        .focusable()
        .focusEffectDisabled()
        .onKeyPress(.escape) {
            if selectedGrantID != nil {
                selectedGrantID = nil
                return .handled
            }
            return .ignored
        }
        .onChange(of: sessionWorkspacePath) { _, _ in
            confirmReset = false
            if state.focusedTrustGrantID == nil {
                selectedGrantID = nil
            }
        }
    }

    // MARK: - Center 6-Category Project Trust Stream

    @ViewBuilder
    private var centerCategoriesPane: some View {
        if let profile = activeProfile {
            VStack(spacing: 0) {
                projectHeaderBar(profile)

                Rectangle()
                    .fill(AGTheme.divider)
                    .frame(height: 1)

                ScrollViewReader { scrollProxy in
                    ScrollView {
                        VStack(alignment: .leading, spacing: 10) {
                            networkRulesCard(profile)
                            mountsAndLocalhostCard(profile)
                            dotenvPolicyAndBinderCard(profile)
                            mcpAllowlistCard(profile)
                            credentialsAndSSHCard(profile)
                            hostCommandsCard(profile)
                        }
                        .padding(12)
                    }
                    .background(AGTheme.canvasBg)
                    .onAppear {
                        if let fid = state.focusedTrustGrantID, !fid.isEmpty {
                            selectedGrantID = fid
                            state.focusedTrustGrantID = nil
                            DispatchQueue.main.async {
                                withAnimation(.easeInOut(duration: 0.2)) {
                                    scrollProxy.scrollTo(fid, anchor: .center)
                                }
                            }
                        }
                    }
                    .onChange(of: state.focusedTrustGrantID) { _, fid in
                        if let fid = fid, !fid.isEmpty {
                            selectedGrantID = fid
                            state.focusedTrustGrantID = nil
                            withAnimation(.easeInOut(duration: 0.2)) {
                                scrollProxy.scrollTo(fid, anchor: .center)
                            }
                        }
                    }
                }
            }
        } else {
            VStack(spacing: 8) {
                Image(systemName: "lock.shield")
                    .font(.system(size: 28, weight: .light))
                    .foregroundStyle(AGTheme.textMuted)
                Text("Zero-Trust Baseline Active")
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(AGTheme.textSecondary)
                Text("No project trust grants have been saved yet. Every workspace starts with zero caches, zero outbound internet, and kernel-protected .env* files.")
                    .font(.system(size: 11.5))
                    .foregroundStyle(AGTheme.textMuted)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 380)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(AGTheme.canvasBg)
        }
    }

    private func projectHeaderBar(_ profile: ProjectProfileModel) -> some View {
        HStack(spacing: 10) {
            Image(systemName: "checkmark.shield.fill")
                .font(.system(size: 12.5))
                .foregroundStyle(AGTheme.mint)

            Text((profile.workspacePath as NSString).lastPathComponent)
                .font(.system(size: 12, weight: .semibold))
                .foregroundStyle(AGTheme.textPrimary)

            Text(MacFormat.tildePath(profile.workspacePath))
                .font(.system(size: 11, design: .monospaced))
                .foregroundStyle(AGTheme.textMuted)
                .lineLimit(1)
                .truncationMode(.middle)

            Spacer()

            AGProjectModeMenu(state: state, workspacePath: profile.workspacePath)

            if sessionWorkspacePath == nil && availableWorkspaces.count > 1 {
                Menu {
                    ForEach(availableWorkspaces, id: \.self) { ws in
                        Button {
                            state.focusedTrustWorkspacePath = nil
                            state.focusedTrustGrantID = nil
                            manualWorkspacePath = ws
                            confirmReset = false
                        } label: {
                            HStack {
                                Text((ws as NSString).lastPathComponent)
                                if ws == profile.workspacePath {
                                    Image(systemName: "checkmark")
                                }
                            }
                        }
                    }
                } label: {
                    HStack(spacing: 4) {
                        Text("Switch Project")
                            .font(.system(size: 11, weight: .medium))
                        Image(systemName: "chevron.up.chevron.down")
                            .font(.system(size: 9))
                    }
                    .foregroundStyle(AGTheme.blue)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(RoundedRectangle(cornerRadius: 5).fill(AGTheme.pillBg))
                }
                .menuStyle(.borderlessButton)
                .fixedSize()
            } else {
                Text("\(profile.totalGrantCount) earned grants")
                    .font(.system(size: 10.5, weight: .medium).monospacedDigit())
                    .foregroundStyle(AGTheme.textSecondary)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2)
                    .background(Capsule().fill(AGTheme.pillBg))
            }
        }
        .padding(.horizontal, 14)
        .frame(height: 32)
        .background(AGTheme.inspectorBg)
    }

    // MARK: - 1. L7 Network Rules

    private func networkRulesCard(_ profile: ProjectProfileModel) -> some View {
        let rules = (profile.networkRules ?? []).filter {
            matchesSearch($0.id, $0.match.host, $0.match.path, $0.rationale)
        }
        let sessionRules = ephemeralSessionNetworkRules(for: profile.workspacePath).filter {
            matchesSearch($0.id, $0.match.host, $0.match.path, $0.rationale, $0.scope.sessionKey, formatSessionOwnerLabel($0))
        }
        return trustCategoryCard(
            number: "1",
            icon: "network",
            title: "L7 Network Rules",
            subtitle: "Default 0 ms structured 403 in Steady mode unless matched below",
            count: rules.count + sessionRules.count
        ) {
            if rules.isEmpty && sessionRules.isEmpty {
                emptyCategoryRow("Zero outbound hosts allowed (blocked in Steady mode).")
            } else {
                if rules.isEmpty {
                    emptyCategoryRow("Zero persistent project-wide hosts saved.")
                } else {
                    ForEach(Array(rules.enumerated()), id: \.element.id) { idx, r in
                        if idx > 0 { cardRowDivider() }
                        selectableGrantRow(id: r.id) {
                            badgePill(
                                r.action.uppercased(),
                                color: r.action == "deny" ? AGTheme.red : (r.action == "passthrough" ? AGTheme.cyan : AGTheme.mint)
                            )
                            let methods = (r.match.methods ?? []).isEmpty ? "ANY" : (r.match.methods ?? []).joined(separator: ",")
                            Text(methods)
                                .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                                .foregroundStyle(AGTheme.cyan)
                            Text("\(r.match.host)\((r.match.port ?? 0) > 0 ? ":\(r.match.port!)" : "")\(r.match.path ?? "/**")")
                                .font(.system(size: 11.5, design: .monospaced))
                                .foregroundStyle(AGTheme.textPrimary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                            Text(r.id)
                                .font(.system(size: 10, design: .monospaced))
                                .foregroundStyle(AGTheme.textMuted)
                                .lineLimit(1)
                            Spacer()
                            revokeButton(workspacePath: profile.workspacePath, grantId: r.id)
                        }
                    }
                }

                if !sessionRules.isEmpty {
                    cardRowDivider()
                    HStack(spacing: 6) {
                        Image(systemName: "clock.arrow.circlepath")
                            .font(.system(size: 10, weight: .semibold))
                            .foregroundStyle(AGTheme.yellow)
                        Text("PER-SESSION ALLOWED NETWORK ITEMS (IN-MEMORY • CLEARED ON SESSION END / RESTART)")
                            .font(.system(size: 9.5, weight: .semibold))
                            .tracking(0.4)
                            .foregroundStyle(AGTheme.textMuted)
                        Spacer()
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 6)
                    .background(AGTheme.inspectorBg.opacity(0.65))

                    ForEach(sessionRules) { r in
                        cardRowDivider()
                        selectableGrantRow(id: r.id) {
                            badgePill(
                                r.scope.type.lowercased() == "once" ? "ONCE" : "SESSION",
                                color: AGTheme.yellow
                            )
                            if r.action.lowercased() == "deny" {
                                badgePill("DENY", color: AGTheme.red)
                            }
                            let methods = (r.match.methods ?? []).isEmpty ? "ANY" : (r.match.methods ?? []).joined(separator: ",")
                            Text(methods)
                                .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                                .foregroundStyle(AGTheme.cyan)
                            Text("\(r.match.host)\((r.match.port ?? 0) > 0 ? ":\(r.match.port!)" : "")\(r.match.path ?? "/**")")
                                .font(.system(size: 11.5, design: .monospaced))
                                .foregroundStyle(AGTheme.textPrimary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                            Text(formatSessionOwnerLabel(r))
                                .font(.system(size: 10.5, weight: .medium))
                                .foregroundStyle(AGTheme.textSecondary)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 1.5)
                                .background(RoundedRectangle(cornerRadius: 4).fill(AGTheme.pillBg))
                                .lineLimit(1)
                            Text(r.id)
                                .font(.system(size: 10, design: .monospaced))
                                .foregroundStyle(AGTheme.textMuted)
                                .lineLimit(1)
                            Spacer()
                            Button {
                                if selectedGrantID == r.id {
                                    selectedGrantID = nil
                                }
                                state.removeRule(ruleId: r.id)
                            } label: {
                                Text("Revoke")
                                    .font(.system(size: 10.5, weight: .medium))
                                    .foregroundStyle(AGTheme.red)
                                    .padding(.horizontal, 7)
                                    .padding(.vertical, 2.5)
                                    .background(
                                        RoundedRectangle(cornerRadius: 4, style: .continuous)
                                            .fill(AGTheme.red.opacity(0.12))
                                    )
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 4, style: .continuous)
                                            .strokeBorder(AGTheme.red.opacity(0.30), lineWidth: 1)
                                    )
                            }
                            .buttonStyle(.plain)
                            .help("Revoke session grant \(r.id)")
                        }
                    }
                }
            }
        }
    }

    // MARK: - 2. .sb Filesystem Mounts & Localhost Grants

    private func mountsAndLocalhostCard(_ profile: ProjectProfileModel) -> some View {
        let mounts = (profile.filesystemMounts ?? []).filter {
            matchesSearch($0.id, $0.path, $0.mode, $0.rationale)
        }
        let lh = profile.localhost
        let showLH = lh != nil && matchesSearch(lh?.id, lh?.mode, lh?.rationale, "localhost")
        let total = mounts.count + (showLH ? 1 : 0)

        return trustCategoryCard(
            number: "2",
            icon: "externaldrive.badge.checkmark",
            title: "Seatbelt (.sb) Mounts & Loopback Grants",
            subtitle: "Hot-recompiled into convs/<id>/sandbox.sb on next command",
            count: total
        ) {
            if mounts.isEmpty && !showLH {
                emptyCategoryRow("Workspace R/W + isolated session /tmp only (zero user caches or localhost ports).")
            } else {
                ForEach(Array(mounts.enumerated()), id: \.element.id) { idx, m in
                    if idx > 0 { cardRowDivider() }
                    selectableGrantRow(id: m.id) {
                        badgePill(
                            m.mode == "read-write" ? "R/W MOUNT" : "R/O MOUNT",
                            color: m.mode == "read-write" ? AGTheme.yellow : AGTheme.blue
                        )
                        Text(MacFormat.tildePath(m.path))
                            .font(.system(size: 11.5, design: .monospaced))
                            .foregroundStyle(AGTheme.textPrimary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .agDelayedTooltip(m.path, delay: 2.0)
                        Spacer()
                        revokeButton(workspacePath: profile.workspacePath, grantId: m.id)
                    }
                }

                if showLH, let grant = lh {
                    if !mounts.isEmpty { cardRowDivider() }
                    selectableGrantRow(id: grant.id) {
                        badgePill("LOCALHOST", color: AGTheme.cyan)
                        let desc: String = {
                            if let ports = grant.ports, !ports.isEmpty {
                                return "127.0.0.1:" + ports.map(String.init).joined(separator: ", ")
                            }
                            return "ephemeral-test (127.0.0.1:* excluding :9222, :2375 & harness control ports)"
                        }()
                        Text(desc)
                            .font(.system(size: 11.5, design: .monospaced))
                            .foregroundStyle(AGTheme.textPrimary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                        Spacer()
                        revokeButton(workspacePath: profile.workspacePath, grantId: grant.id)
                    }
                }
            }
        }
    }

    // MARK: - 3. .env* Policy & Quick Key-to-Host Binder

    private func dotenvPolicyAndBinderCard(_ profile: ProjectProfileModel) -> some View {
        let directFiles = (profile.dotenvPolicy?.directFiles ?? []).filter {
            matchesSearch($0.id, $0.relPath, $0.mode, $0.rationale)
        }
        return trustCategoryCard(
            number: "3",
            icon: "lock.doc",
            title: ".env* Policy & Synthetic Key Binder",
            subtitle: "Kernel-denied by default (.env.example/.sample/.template remain readable)",
            count: directFiles.count
        ) {
            VStack(alignment: .leading, spacing: 0) {
                HStack(spacing: 8) {
                    badgePill("KERNEL-DENIED + L7 SYNTHETIC", color: AGTheme.mint)
                    Text("Raw .env* reads return EPERM; bind individual keys to pinned hosts below:")
                        .font(.system(size: 11))
                        .foregroundStyle(AGTheme.textSecondary)
                        .lineLimit(1)
                    Spacer()
                }
                .padding(.horizontal, 12)
                .padding(.top, 9)
                .padding(.bottom, 7)

                // Quick Key-to-Host Binder Bar
                HStack(spacing: 6) {
                    TextField("ENV_VAR", text: $envVarDraft)
                        .textFieldStyle(.roundedBorder)
                        .controlSize(.small)
                        .font(.system(size: 11, design: .monospaced))
                        .frame(width: 138)

                    Text("from")
                        .font(.system(size: 10.5))
                        .foregroundStyle(AGTheme.textMuted)

                    TextField(".env", text: $dotenvFileDraft)
                        .textFieldStyle(.roundedBorder)
                        .controlSize(.small)
                        .font(.system(size: 11, design: .monospaced))
                        .frame(width: 78)

                    Image(systemName: "arrow.right")
                        .font(.system(size: 10))
                        .foregroundStyle(AGTheme.textMuted)

                    TextField("api.example.com", text: $pinnedHostDraft)
                        .textFieldStyle(.roundedBorder)
                        .controlSize(.small)
                        .font(.system(size: 11, design: .monospaced))
                        .frame(minWidth: 120, maxWidth: .infinity)

                    Button("Bind Key") {
                        let key = envVarDraft.trimmingCharacters(in: .whitespacesAndNewlines)
                        let file = dotenvFileDraft.trimmingCharacters(in: .whitespacesAndNewlines)
                        let host = pinnedHostDraft.trimmingCharacters(in: .whitespacesAndNewlines)
                        guard !key.isEmpty, !host.isEmpty else { return }
                        state.bindProjectCredential(
                            workspacePath: profile.workspacePath,
                            binding: CredentialBindingModel(
                                provider: "dotenv",
                                profile: key.lowercased(),
                                envVar: key,
                                dotenvFile: file.isEmpty ? ".env" : file,
                                hosts: [host],
                                rationale: "Bound via CageyUI Project Trust"
                            )
                        )
                    }
                    .buttonStyle(AGPrimaryButtonStyle())
                    .fixedSize()
                }
                .padding(.horizontal, 12)
                .padding(.bottom, 10)

                if !directFiles.isEmpty {
                    cardRowDivider()
                    ForEach(Array(directFiles.enumerated()), id: \.element.id) { idx, df in
                        if idx > 0 { cardRowDivider() }
                        selectableGrantRow(id: df.id) {
                            badgePill(df.mode.uppercased(), color: AGTheme.yellow)
                            Text(df.relPath)
                                .font(.system(size: 11.5, design: .monospaced))
                                .foregroundStyle(AGTheme.textPrimary)
                            if let rat = df.rationale, !rat.isEmpty {
                                Text("— \(rat)")
                                    .font(.system(size: 11))
                                    .foregroundStyle(AGTheme.textMuted)
                                    .lineLimit(1)
                            }
                            Spacer()
                            revokeButton(workspacePath: profile.workspacePath, grantId: df.id)
                        }
                    }
                }
            }
        }
    }

    // MARK: - 4. 3rd-Party MCP Tool Allowlist

    private func mcpAllowlistCard(_ profile: ProjectProfileModel) -> some View {
        let tools = (profile.allowedMcpTools ?? []).filter {
            matchesSearch($0.id, $0.entry, $0.rationale)
        }
        return trustCategoryCard(
            number: "4",
            icon: "puzzlepiece.extension",
            title: "3rd-Party MCP Tool Allowlist",
            subtitle: "All external MCP tools prompt on first call until allowlisted per project",
            count: tools.count
        ) {
            if tools.isEmpty {
                emptyCategoryRow("Zero 3rd-party MCP tools allowlisted (every call requires confirmation).")
            } else {
                ForEach(Array(tools.enumerated()), id: \.element.id) { idx, m in
                    if idx > 0 { cardRowDivider() }
                    selectableGrantRow(id: m.id) {
                        badgePill("MCP ALLOW", color: AGTheme.blue)
                        Text(m.entry)
                            .font(.system(size: 11.5, weight: .medium, design: .monospaced))
                            .foregroundStyle(AGTheme.textPrimary)
                        if let rat = m.rationale, !rat.isEmpty {
                            Text("• \(rat)")
                                .font(.system(size: 11))
                                .foregroundStyle(AGTheme.textMuted)
                                .lineLimit(1)
                        }
                        Spacer()
                        revokeButton(workspacePath: profile.workspacePath, grantId: m.id)
                    }
                }
            }
        }
    }

    // MARK: - 5. Bound Credential & SSH Profiles

    private func credentialsAndSSHCard(_ profile: ProjectProfileModel) -> some View {
        let creds = (profile.credentialBindings ?? []).filter {
            matchesSearch($0.id, $0.provider, $0.profile, $0.envVar, ($0.hosts ?? []).joined(separator: ","))
        }
        let sshs = (profile.sshHosts ?? []).filter {
            matchesSearch($0.id, $0.host, String($0.port), $0.rationale)
        }
        return trustCategoryCard(
            number: "5",
            icon: "key.radiowaves.forward",
            title: "Bound Credential & SSH Profiles",
            subtitle: "1:1 synthetic cagey_* tokens swapped at L7 only on pinned hosts + Exfiltration Tripwire",
            count: creds.count + sshs.count
        ) {
            if creds.isEmpty && sshs.isEmpty {
                emptyCategoryRow("Zero credentials or SSH endpoints bound (no tokens projected into cagey exec).")
            } else {
                ForEach(Array(creds.enumerated()), id: \.element.id) { idx, cb in
                    if idx > 0 { cardRowDivider() }
                    selectableGrantRow(id: cb.id) {
                        badgePill(cb.provider.uppercased(), color: AGTheme.mint)
                        let label: String = {
                            if cb.provider == "dotenv", let ev = cb.envVar, !ev.isEmpty {
                                return "\(ev) (\(cb.dotenvFile ?? ".env"))"
                            }
                            return "\(cb.provider):\(cb.profile)"
                        }()
                        Text(label)
                            .font(.system(size: 11.5, weight: .medium, design: .monospaced))
                            .foregroundStyle(AGTheme.textPrimary)
                        if let hosts = cb.hosts, !hosts.isEmpty {
                            Image(systemName: "arrow.right")
                                .font(.system(size: 9.5))
                                .foregroundStyle(AGTheme.textMuted)
                            Text(hosts.joined(separator: ", "))
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(AGTheme.cyan)
                                .lineLimit(1)
                                .truncationMode(.middle)
                        }
                        Spacer()
                        revokeButton(workspacePath: profile.workspacePath, grantId: cb.id)
                    }
                }

                ForEach(Array(sshs.enumerated()), id: \.element.id) { idx, sh in
                    if !creds.isEmpty || idx > 0 { cardRowDivider() }
                    selectableGrantRow(id: sh.id) {
                        badgePill("SSH TUNNEL", color: AGTheme.cyan)
                        Text("ssh://\(sh.host):\(sh.port)")
                            .font(.system(size: 11.5, design: .monospaced))
                            .foregroundStyle(AGTheme.textPrimary)
                        Text("(git push still requires interactive approval)")
                            .font(.system(size: 10.5))
                            .foregroundStyle(AGTheme.textMuted)
                            .lineLimit(1)
                        Spacer()
                        revokeButton(workspacePath: profile.workspacePath, grantId: sh.id)
                    }
                }
            }
        }
    }

    // MARK: - 6. Promoted Host Commands (once <-> workspace toggle)

    private func hostCommandsCard(_ profile: ProjectProfileModel) -> some View {
        let cmds = (profile.hostCommands ?? []).filter {
            matchesSearch($0.id, $0.argvPrefix.joined(separator: " "), $0.lifetime, $0.rationale)
        }
        return trustCategoryCard(
            number: "6",
            icon: "terminal.fill",
            title: "Promoted Host Commands",
            subtitle: "Direct argv execution outside Seatbelt (shell wrappers /bin/sh -c permanently rejected)",
            count: cmds.count
        ) {
            if cmds.isEmpty {
                emptyCategoryRow("Zero promoted host commands (100% of commands run inside Seatbelt).")
            } else {
                ForEach(Array(cmds.enumerated()), id: \.element.id) { idx, hc in
                    if idx > 0 { cardRowDivider() }
                    selectableGrantRow(id: hc.id) {
                        Circle()
                            .fill(AGTheme.yellow)
                            .frame(width: 6, height: 6)

                        Text(MacFormat.formatArgvArray(hc.argvPrefix))
                            .font(.system(size: 11.5, design: .monospaced))
                            .foregroundStyle(AGTheme.textPrimary)
                            .lineLimit(1)
                            .truncationMode(.middle)

                        Spacer()

                        // once <-> workspace toggle pills
                        HStack(spacing: 2) {
                            lifetimePillButton(
                                label: "once",
                                active: hc.lifetime == "once",
                                workspacePath: profile.workspacePath,
                                grantId: hc.id
                            )
                            lifetimePillButton(
                                label: "workspace",
                                active: hc.lifetime == "workspace",
                                workspacePath: profile.workspacePath,
                                grantId: hc.id
                            )
                        }
                        .padding(2)
                        .background(RoundedRectangle(cornerRadius: 5).fill(AGTheme.trackBg))
                        .overlay(RoundedRectangle(cornerRadius: 5).strokeBorder(AGTheme.divider, lineWidth: 1))

                        revokeButton(workspacePath: profile.workspacePath, grantId: hc.id)
                    }
                }
            }
        }
    }

    // MARK: - Right 395px Grant Detail or Project Posture Pane

    @ViewBuilder
    private var rightDetailOrProjectSummaryPane: some View {
        if let profile = activeProfile,
           let selected = resolveSelectedGrant(in: profile) {
            rightGrantDetailPane(selected, profile: profile)
        } else {
            rightProjectSummaryPane
        }
    }

    private func supportsMatchedTraffic(_ item: SelectedTrustGrantItem) -> Bool {
        switch item {
        case .networkRule, .credential:
            return true
        default:
            return false
        }
    }

    private func resolveMatchedRequests(for item: SelectedTrustGrantItem, limit: Int = 10) -> [RequestRow] {
        switch item {
        case .networkRule(let r, _):
            return state.sqliteReader.fetchRequestsForRule(ruleId: r.id, limit: limit).recent
        case .credential(let cb):
            let lbl: String = {
                if cb.provider == "dotenv", let ev = cb.envVar, !ev.isEmpty {
                    return "dotenv:\(ev)"
                }
                return "\(cb.provider):\(cb.profile)"
            }()
            return state.sqliteReader.fetchRequestsForCredentialBinding(bindingLabel: lbl, limit: limit)
        default:
            return []
        }
    }

    private func rightGrantDetailPane(_ item: SelectedTrustGrantItem, profile: ProjectProfileModel) -> some View {
        let meta = grantDisplayMeta(item, profile: profile)
        let originTC = resolveOriginatingToolCall(for: item, workspacePath: profile.workspacePath)
        let showTraffic = supportsMatchedTraffic(item)
        let matchedReqs = showTraffic ? resolveMatchedRequests(for: item, limit: 10) : []

        return VStack(alignment: .leading, spacing: 0) {
            // Header
            HStack(alignment: .center, spacing: 8) {
                Image(systemName: meta.icon)
                    .font(.system(size: 13.5, weight: .semibold))
                    .foregroundStyle(meta.accent)
                Text(meta.title)
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(AGTheme.textPrimary)
                Spacer()
                badgePill(meta.badge, color: meta.accent)
                Button {
                    selectedGrantID = nil
                } label: {
                    Image(systemName: "xmark")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(AGTheme.textMuted)
                        .frame(width: 22, height: 22)
                        .background(RoundedRectangle(cornerRadius: 5).fill(AGTheme.pillBg))
                }
                .buttonStyle(.plain)
                .help("Deselect grant and return to Project Posture (Esc)")
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 11)

            Rectangle().fill(AGTheme.divider).frame(height: 1)

            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    // Full untruncated target / rule expression box
                    VStack(alignment: .leading, spacing: 6) {
                        Text("GRANT EXPRESSION")
                            .font(.system(size: 10, weight: .semibold))
                            .tracking(0.5)
                            .foregroundStyle(AGTheme.textMuted)

                        Text(meta.expression)
                            .font(.system(size: 11.5, weight: .medium, design: .monospaced))
                            .foregroundStyle(AGTheme.cyan)
                            .textSelection(.enabled)
                            .fixedSize(horizontal: false, vertical: true)
                            .padding(10)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(RoundedRectangle(cornerRadius: 6).fill(AGTheme.codeBg))
                            .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(AGTheme.codeBorder, lineWidth: 1))

                        if !meta.extraLines.isEmpty {
                            ForEach(meta.extraLines, id: \.self) { line in
                                Text(line)
                                    .font(.system(size: 10.5, design: .monospaced))
                                    .foregroundStyle(AGTheme.textSecondary)
                                    .textSelection(.enabled)
                            }
                        }
                    }

                    Rectangle().fill(AGTheme.divider).frame(height: 1)

                    // Metadata KV
                    VStack(alignment: .leading, spacing: 4) {
                        Text("GRANT DETAILS")
                            .font(.system(size: 10, weight: .semibold))
                            .tracking(0.5)
                            .foregroundStyle(AGTheme.textMuted)

                        summaryKV("Grant ID", item.id, mono: true)
                        summaryKV("Scope", meta.scopeLabel)
                        summaryKV("Persistence", meta.persistenceLabel)
                        if let sessLabel = meta.sessionLabel {
                            summaryKV("Session", sessLabel)
                        }
                        if let tc = originTC {
                            HStack(alignment: .firstTextBaseline, spacing: 8) {
                                Text("Granted On")
                                    .font(.system(size: 11, weight: .medium))
                                    .foregroundStyle(AGTheme.textMuted)
                                    .frame(width: 92, alignment: .trailing)

                                Button {
                                    onJumpToTimeline?("tc:\(tc.toolCallId)", tc.sessionKey, .fullTimeline)
                                } label: {
                                    HStack(spacing: 4) {
                                        Image(systemName: AGToolIcon.symbol(for: tc.toolName))
                                            .font(.system(size: 10.5))
                                        Text(tc.toolName)
                                            .font(.system(size: 11, design: .monospaced))
                                            .lineLimit(1)
                                            .truncationMode(.middle)
                                        Image(systemName: "arrow.up.right")
                                            .font(.system(size: 9))
                                    }
                                    .foregroundStyle(AGTheme.blue)
                                }
                                .buttonStyle(.plain)
                                .help("View originating tool call \(tc.toolCallId) in Timeline")

                                Spacer(minLength: 0)
                            }
                            .padding(.vertical, 2)
                        }
                        summaryKV("Workspace", MacFormat.tildePath(profile.workspacePath), mono: true)
                        if let created = meta.createdAt, !created.isEmpty {
                            summaryKV("Created", MacFormat.relativeOrShortTimestamp(created))
                        }
                        if let rat = meta.rationale, !rat.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                            HStack(alignment: .firstTextBaseline, spacing: 8) {
                                Text("Rationale")
                                    .font(.system(size: 11, weight: .medium))
                                    .foregroundStyle(AGTheme.textMuted)
                                    .frame(width: 92, alignment: .trailing)
                                Text(rat)
                                    .font(.system(size: 11.5))
                                    .foregroundStyle(AGTheme.textPrimary)
                                    .textSelection(.enabled)
                                    .fixedSize(horizontal: false, vertical: true)
                                Spacer(minLength: 0)
                            }
                            .padding(.vertical, 2)
                        }
                    }

                    Rectangle().fill(AGTheme.divider).frame(height: 1)

                    // Revoke Action
                    HStack {
                        Button {
                            selectedGrantID = nil
                            if case .networkRule(_, let isEph) = item, isEph {
                                state.removeRule(ruleId: item.id)
                            } else {
                                state.revokeProjectGrant(workspacePath: profile.workspacePath, grantId: item.id)
                            }
                        } label: {
                            Text("Revoke Grant")
                                .font(.system(size: 11.5, weight: .medium))
                        }
                        .buttonStyle(AGDestructiveButtonStyle())

                        Spacer()
                    }

                    // Recent Matched Traffic (below Revoke Grant, understated)
                    if showTraffic {
                        Rectangle().fill(AGTheme.divider).frame(height: 1)

                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                Text(matchedReqs.count == 10 ? "LAST 10 MATCHED REQUESTS" : "RECENT MATCHED REQUESTS (\(matchedReqs.count))")
                                    .font(.system(size: 10, weight: .semibold))
                                    .tracking(0.5)
                                    .foregroundStyle(AGTheme.textMuted)
                                Spacer()
                            }

                            if matchedReqs.isEmpty {
                                Text("No recorded HTTP requests matched this grant yet.")
                                    .font(.system(size: 11))
                                    .foregroundStyle(AGTheme.textMuted)
                            } else {
                                VStack(spacing: 0) {
                                    ForEach(Array(matchedReqs.enumerated()), id: \.element.id) { idx, rq in
                                        if idx > 0 { cardRowDivider() }
                                        Button {
                                            onJumpToTimeline?("rq:\(rq.id)", rq.sessionKey, .fullTimeline)
                                        } label: {
                                            HStack(spacing: 7) {
                                                Text(MacFormat.shortClockTime(rq.timestamp))
                                                    .font(.system(size: 10, design: .monospaced).monospacedDigit())
                                                    .foregroundStyle(AGTheme.textMuted)
                                                Text(rq.method)
                                                    .font(.system(size: 10, weight: .semibold, design: .monospaced))
                                                    .foregroundStyle(AGTheme.textSecondary)
                                                    .frame(width: 34, alignment: .leading)
                                                Text("\(rq.host)\(rq.path)")
                                                    .font(.system(size: 10.5, design: .monospaced))
                                                    .foregroundStyle(AGTheme.textSecondary)
                                                    .lineLimit(1)
                                                    .truncationMode(.middle)
                                                Spacer(minLength: 4)
                                                if let sc = rq.statusCode {
                                                    Text("\(sc)")
                                                        .font(.system(size: 10, weight: .medium, design: .monospaced).monospacedDigit())
                                                        .foregroundStyle(rq.decision == "deny" ? AGTheme.red : AGTheme.mint.opacity(0.85))
                                                }
                                            }
                                            .padding(.horizontal, 9)
                                            .padding(.vertical, 6)
                                            .contentShape(Rectangle())
                                        }
                                        .buttonStyle(.plain)
                                        .help("Inspect \(rq.method) \(rq.host)\(rq.path)")
                                    }
                                }
                                .background(RoundedRectangle(cornerRadius: 6).fill(AGTheme.codeBg))
                                .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(AGTheme.codeBorder, lineWidth: 1))
                            }
                        }
                    }
                }
                .padding(14)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(AGTheme.inspectorBg)
    }

    private struct GrantDisplayMeta {
        let icon: String
        let title: String
        let badge: String
        let accent: Color
        let expression: String
        let extraLines: [String]
        let scopeLabel: String
        let persistenceLabel: String
        let sessionLabel: String?
        let createdAt: String?
        let rationale: String?
    }

    private func grantDisplayMeta(_ item: SelectedTrustGrantItem, profile: ProjectProfileModel) -> GrantDisplayMeta {
        let yamlName = "\(profile.workspaceId).yaml"
        switch item {
        case .networkRule(let r, let isEph):
            let methodsText: String = {
                if r.action.lowercased() == "passthrough" { return "TLS PASSTHROUGH" }
                if let ms = r.match.methods, !ms.isEmpty { return ms.map { $0.uppercased() }.joined(separator: ", ") }
                return "ANY"
            }()
            let portPart = (r.match.port ?? 0) > 0 ? ":\(r.match.port!)" : ""
            let pathPart = r.action.lowercased() == "passthrough" ? "" : (r.match.path ?? "/**")
            let expr = "[\(methodsText)]  \(r.match.host.isEmpty ? "*" : r.match.host)\(portPart)\(pathPart)"
            var extras: [String] = []
            if let hdrs = r.match.headers, !hdrs.isEmpty {
                for key in hdrs.keys.sorted() {
                    if let hm = hdrs[key] {
                        if let ex = hm.exact {
                            extras.append("Header \(key) == \"\(ex)\"")
                        } else if let re = hm.regex {
                            extras.append("Header \(key) ~= /\(re)/")
                        } else if hm.present == true {
                            extras.append("Header \(key) present")
                        }
                    }
                }
            }
            let st = r.scope.type.lowercased()
            let accent = r.action.lowercased() == "deny" ? AGTheme.red : (isEph ? AGTheme.yellow : AGTheme.mint)
            let sessLbl: String? = {
                if isEph || !(r.sourceSessionKey ?? "").isEmpty {
                    let key = r.scope.sessionKey ?? r.sourceSessionKey
                    if let k = key, !k.isEmpty {
                        if let s = state.sessions.first(where: { $0.sessionKey == k }) {
                            return "\(s.harness) • \(s.displayName)"
                        }
                        return formatSessionOwnerLabel(r)
                    }
                }
                return nil
            }()
            return GrantDisplayMeta(
                icon: isEph ? "clock.arrow.circlepath" : "network",
                title: isEph ? (st == "once" ? "One-Time Network Rule" : "Per-Session Network Rule") : "Project Network Rule",
                badge: isEph ? (st == "once" ? "ONCE" : "SESSION") : r.action.uppercased(),
                accent: accent,
                expression: expr,
                extraLines: extras,
                scopeLabel: isEph ? "Current Session Only" : "Project (\((profile.workspacePath as NSString).lastPathComponent))",
                persistenceLabel: isEph ? "In-memory only (cleared on restart)" : "Persistent (\(yamlName))",
                sessionLabel: sessLbl,
                createdAt: r.createdAt,
                rationale: r.rationale
            )

        case .mount(let m):
            let isEph = m.id.hasPrefix("mnt-eph")
            return GrantDisplayMeta(
                icon: "externaldrive.badge.checkmark",
                title: "Seatbelt Filesystem Mount",
                badge: m.mode == "read-write" ? "R/W MOUNT" : "R/O MOUNT",
                accent: m.mode == "read-write" ? AGTheme.yellow : AGTheme.blue,
                expression: "\(m.mode.uppercased())  \(m.path)",
                extraLines: [],
                scopeLabel: isEph ? "Active Daemon Session" : "Project (\((profile.workspacePath as NSString).lastPathComponent))",
                persistenceLabel: isEph ? "In-memory only (cleared on restart)" : "Persistent (\(yamlName))",
                sessionLabel: sessionLabelFromKey(m.sourceSessionKey),
                createdAt: m.createdAt,
                rationale: m.rationale
            )

        case .localhost(let l):
            let isEph = l.id.hasPrefix("lh-eph")
            let expr: String = {
                if let ports = l.ports, !ports.isEmpty {
                    return "127.0.0.1:" + ports.map(String.init).joined(separator: ", ")
                }
                return "ephemeral-test (127.0.0.1:* excluding :9222, :2375 & harness control ports)"
            }()
            return GrantDisplayMeta(
                icon: "network.badge.shield.half.filled",
                title: "Loopback Localhost Grant",
                badge: "LOCALHOST",
                accent: AGTheme.cyan,
                expression: expr,
                extraLines: [],
                scopeLabel: isEph ? "Active Daemon Session" : "Project (\((profile.workspacePath as NSString).lastPathComponent))",
                persistenceLabel: isEph ? "In-memory only (cleared on restart)" : "Persistent (\(yamlName))",
                sessionLabel: sessionLabelFromKey(l.sourceSessionKey),
                createdAt: l.createdAt,
                rationale: l.rationale
            )

        case .dotenvFile(let df):
            return GrantDisplayMeta(
                icon: "lock.doc",
                title: "Direct .env* File Override",
                badge: df.mode.uppercased(),
                accent: AGTheme.yellow,
                expression: "\(df.mode)  \(df.relPath)",
                extraLines: [],
                scopeLabel: "Project (\((profile.workspacePath as NSString).lastPathComponent))",
                persistenceLabel: "Persistent (\(yamlName))",
                sessionLabel: sessionLabelFromKey(df.sourceSessionKey),
                createdAt: df.createdAt,
                rationale: df.rationale
            )

        case .mcpTool(let m):
            let isEph = m.id.hasPrefix("mcp-eph")
            return GrantDisplayMeta(
                icon: "puzzlepiece.extension",
                title: "3rd-Party MCP Tool Allowlist",
                badge: "MCP ALLOW",
                accent: AGTheme.blue,
                expression: m.entry,
                extraLines: [],
                scopeLabel: isEph ? "Active Daemon Session" : "Project (\((profile.workspacePath as NSString).lastPathComponent))",
                persistenceLabel: isEph ? "In-memory only (cleared on restart)" : "Persistent (\(yamlName))",
                sessionLabel: sessionLabelFromKey(m.sourceSessionKey),
                createdAt: m.createdAt,
                rationale: m.rationale
            )

        case .credential(let cb):
            let label: String = {
                if cb.provider == "dotenv", let ev = cb.envVar, !ev.isEmpty {
                    return "dotenv:\(ev) (\(cb.dotenvFile ?? ".env"))"
                }
                return "\(cb.provider):\(cb.profile)"
            }()
            let pinned = (cb.hosts ?? []).map { "→ \($0)" }
            return GrantDisplayMeta(
                icon: "key.radiowaves.forward",
                title: "Bound Synthetic Credential",
                badge: cb.provider.uppercased(),
                accent: AGTheme.mint,
                expression: label,
                extraLines: pinned,
                scopeLabel: "Project (\((profile.workspacePath as NSString).lastPathComponent))",
                persistenceLabel: "Persistent (\(yamlName))",
                sessionLabel: sessionLabelFromKey(cb.sourceSessionKey),
                createdAt: cb.createdAt,
                rationale: cb.rationale
            )

        case .sshHost(let sh):
            return GrantDisplayMeta(
                icon: "key.radiowaves.forward",
                title: "SSH Endpoint Grant",
                badge: "SSH TUNNEL",
                accent: AGTheme.cyan,
                expression: "ssh://\(sh.host):\(sh.port)",
                extraLines: ["git push still requires per-invocation confirmation"],
                scopeLabel: "Project (\((profile.workspacePath as NSString).lastPathComponent))",
                persistenceLabel: "Persistent (\(yamlName))",
                sessionLabel: sessionLabelFromKey(sh.sourceSessionKey),
                createdAt: sh.createdAt,
                rationale: sh.rationale
            )

        case .hostCommand(let hc):
            let isOnce = (hc.lifetime == "once")
            return GrantDisplayMeta(
                icon: "terminal.fill",
                title: "Promoted Host Command",
                badge: isOnce ? "ONCE" : "WORKSPACE",
                accent: AGTheme.yellow,
                expression: MacFormat.formatArgvArray(hc.argvPrefix),
                extraLines: (hc.cwd != nil && !(hc.cwd!.isEmpty)) ? ["cwd: \(MacFormat.tildePath(hc.cwd!))"] : [],
                scopeLabel: isOnce ? "One-time host execution" : "Project (\((profile.workspacePath as NSString).lastPathComponent))",
                persistenceLabel: isOnce ? "In-memory only" : "Persistent (\(yamlName))",
                sessionLabel: sessionLabelFromKey(hc.sourceSessionKey),
                createdAt: hc.createdAt,
                rationale: hc.rationale
            )
        }
    }

    private func sessionLabelFromKey(_ sk: String?) -> String? {
        guard let k = sk?.trimmingCharacters(in: .whitespacesAndNewlines), !k.isEmpty else {
            return nil
        }
        if let s = state.sessions.first(where: { $0.sessionKey == k }) {
            return "\(s.harness) • \(s.displayName)"
        }
        return k
    }

    private func resolveOriginatingToolCall(for item: SelectedTrustGrantItem, workspacePath: String) -> ToolCallRow? {
        switch item {
        case .networkRule(let r, _):
            if let tid = r.sourceToolCallId, !tid.isEmpty,
               let tc = state.sqliteReader.fetchToolCallByID(tid) {
                return tc
            }
            let cleanHost = r.match.host.replacingOccurrences(of: "*.", with: "")
            let sessKey = r.scope.sessionKey ?? r.sourceSessionKey
            if let tc = state.sqliteReader.findOriginatingRequestToolCall(
                workspacePath: workspacePath,
                sessionKey: sessKey,
                toolKeywords: ["request_network_access", "request_credential_binding"],
                targetNeedle: cleanHost == "*" ? nil : cleanHost
            ) {
                return tc
            }
            let (_, earliestReqTC) = state.sqliteReader.fetchRequestsForRule(ruleId: r.id, limit: 1)
            if let etid = earliestReqTC, !etid.isEmpty {
                return state.sqliteReader.fetchToolCallByID(etid)
            }
            return nil

        case .mount(let m):
            if let tid = m.sourceToolCallId, !tid.isEmpty,
               let tc = state.sqliteReader.fetchToolCallByID(tid) {
                return tc
            }
            let base = (m.path as NSString).lastPathComponent
            return state.sqliteReader.findOriginatingRequestToolCall(
                workspacePath: workspacePath,
                sessionKey: m.sourceSessionKey,
                toolKeywords: ["request_sandbox_mount"],
                targetNeedle: base
            )

        case .localhost(let l):
            if let tid = l.sourceToolCallId, !tid.isEmpty,
               let tc = state.sqliteReader.fetchToolCallByID(tid) {
                return tc
            }
            return state.sqliteReader.findOriginatingRequestToolCall(
                workspacePath: workspacePath,
                sessionKey: l.sourceSessionKey,
                toolKeywords: ["request_localhost_access"],
                targetNeedle: nil
            )

        case .dotenvFile(let df):
            if let tid = df.sourceToolCallId, !tid.isEmpty,
               let tc = state.sqliteReader.fetchToolCallByID(tid) {
                return tc
            }
            return state.sqliteReader.findOriginatingRequestToolCall(
                workspacePath: workspacePath,
                sessionKey: df.sourceSessionKey,
                toolKeywords: ["request_sandbox_mount"],
                targetNeedle: df.relPath
            )

        case .mcpTool(let m):
            if let tid = m.sourceToolCallId, !tid.isEmpty,
               let tc = state.sqliteReader.fetchToolCallByID(tid) {
                return tc
            }
            return nil

        case .credential(let cb):
            if let tid = cb.sourceToolCallId, !tid.isEmpty,
               let tc = state.sqliteReader.fetchToolCallByID(tid) {
                return tc
            }
            return state.sqliteReader.findOriginatingRequestToolCall(
                workspacePath: workspacePath,
                sessionKey: cb.sourceSessionKey,
                toolKeywords: ["request_credential_binding"],
                targetNeedle: cb.provider
            )

        case .sshHost(let sh):
            if let tid = sh.sourceToolCallId, !tid.isEmpty,
               let tc = state.sqliteReader.fetchToolCallByID(tid) {
                return tc
            }
            return state.sqliteReader.findOriginatingRequestToolCall(
                workspacePath: workspacePath,
                sessionKey: sh.sourceSessionKey,
                toolKeywords: ["request_credential_binding"],
                targetNeedle: sh.host
            )

        case .hostCommand(let hc):
            if let tid = hc.sourceToolCallId, !tid.isEmpty,
               let tc = state.sqliteReader.fetchToolCallByID(tid) {
                return tc
            }
            let bin = ((hc.argvPrefix.first ?? "") as NSString).lastPathComponent
            return state.sqliteReader.findOriginatingRequestToolCall(
                workspacePath: workspacePath,
                sessionKey: hc.sourceSessionKey,
                toolKeywords: ["request_host_command"],
                targetNeedle: bin.isEmpty ? nil : bin
            )
        }
    }

    private var rightProjectSummaryPane: some View {
        VStack(alignment: .leading, spacing: 0) {
            if let profile = activeProfile {
                ScrollView {
                    VStack(alignment: .leading, spacing: 14) {
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                Image(systemName: "shield.lefthalf.filled.badge.checkmark")
                                    .font(.system(size: 14))
                                    .foregroundStyle(AGTheme.blue)
                                Text((profile.workspacePath as NSString).lastPathComponent)
                                    .font(.system(size: 13.5, weight: .semibold))
                                    .foregroundStyle(AGTheme.textPrimary)
                                Spacer()
                                Button {
                                    copyWorkspaceWithFeedback(profile.workspacePath)
                                } label: {
                                    HStack(spacing: 4) {
                                        if copiedWorkspacePath {
                                            Text("Copied")
                                                .font(.system(size: 10, weight: .medium))
                                                .foregroundStyle(AGTheme.mint)
                                        }
                                        Image(systemName: copiedWorkspacePath ? "checkmark" : "doc.on.doc")
                                            .font(.system(size: 11))
                                            .foregroundStyle(copiedWorkspacePath ? AGTheme.mint : AGTheme.textSecondary)
                                    }
                                }
                                .buttonStyle(.borderless)
                                .help("Copy workspace path")
                            }

                            Text(MacFormat.tildePath(profile.workspacePath))
                                .font(.system(size: 11.5, design: .monospaced))
                                .foregroundStyle(AGTheme.textSecondary)
                                .lineLimit(2)
                                .truncationMode(.middle)
                                .contentShape(Rectangle())
                                .onTapGesture(count: 2) {
                                    copyWorkspaceWithFeedback(profile.workspacePath)
                                }
                                .contextMenu {
                                    Button("Copy Workspace Path") {
                                        copyWorkspaceWithFeedback(profile.workspacePath)
                                    }
                                }
                                .help("Double-click to copy workspace path")
                        }

                        Rectangle().fill(AGTheme.divider).frame(height: 1)

                        VStack(alignment: .leading, spacing: 4) {
                            Text("PROFILE METADATA")
                                .font(.system(size: 10, weight: .semibold))
                                .tracking(0.5)
                                .foregroundStyle(AGTheme.textMuted)

                            summaryKV("Profile ID", "\(profile.workspaceId).yaml", mono: true)
                            summaryKV("Earned Grants", "\(profile.totalGrantCount)")
                            let activeSessRuleCnt = ephemeralSessionNetworkRules(for: profile.workspacePath).count
                            if activeSessRuleCnt > 0 {
                                summaryKV("Session Rules", "\(activeSessRuleCnt) active (ephemeral)")
                            }
                            summaryKV("Project Mode", state.projectModeBadgeText(for: profile.workspacePath))
                            summaryKV("Global Proxy", state.globalModeBadgeText)
                            if let updated = profile.updatedAt, !updated.isEmpty {
                                summaryKV("Last Updated", MacFormat.relativeOrShortTimestamp(updated))
                            }
                        }

                        Rectangle().fill(AGTheme.divider).frame(height: 1)

                        VStack(alignment: .leading, spacing: 6) {
                            Text("PERMANENT KERNEL INVARIANTS")
                                .font(.system(size: 10, weight: .semibold))
                                .tracking(0.5)
                                .foregroundStyle(AGTheme.textMuted)

                            invariantRow(icon: "lock.fill", color: AGTheme.mint, text: "~/.ssh, ~/.aws, ~/.config/gcloud, Keychains hard-denied")
                            invariantRow(icon: "lock.doc.fill", color: AGTheme.mint, text: "Workspace .env* kernel-denied unless explicitly overridden")
                            invariantRow(icon: "network.badge.shield.half.filled", color: AGTheme.blue, text: "Loopback locked to 127.0.0.1:11111 + filtered ssh-agent.sock")
                            invariantRow(icon: "exclamationmark.shield.fill", color: AGTheme.red, text: "Exfiltration Tripwire blocks cagey_* tokens on non-pinned hosts")
                            invariantRow(icon: "arrow.up.doc.fill", color: AGTheme.yellow, text: "git push always requires interactive confirmation")
                        }

                        Rectangle().fill(AGTheme.divider).frame(height: 1)

                        // Reset Project to Zero-Trust
                        VStack(alignment: .leading, spacing: 8) {
                            Text("ZERO-TRUST RESET")
                                .font(.system(size: 10, weight: .semibold))
                                .tracking(0.5)
                                .foregroundStyle(AGTheme.textMuted)

                            Text("Revoke all earned network rules, cache mounts, localhost ports, MCP allowlists, bound credentials, and promoted host commands for this workspace in one step.")
                                .font(.system(size: 11))
                                .foregroundStyle(AGTheme.textSecondary)
                                .fixedSize(horizontal: false, vertical: true)

                            if confirmReset {
                                HStack(spacing: 8) {
                                    Button("Cancel") {
                                        confirmReset = false
                                    }
                                    Button("Confirm Zero-Trust Reset") {
                                        state.resetProjectTrust(workspacePath: profile.workspacePath)
                                        confirmReset = false
                                    }
                                    .buttonStyle(AGDestructiveButtonStyle())
                                }
                            } else {
                                Button("Reset Project to Zero-Trust…") {
                                    confirmReset = true
                                }
                                .buttonStyle(AGDestructiveButtonStyle())
                            }
                        }
                    }
                    .padding(14)
                }
            } else {
                Spacer()
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(AGTheme.inspectorBg)
    }

    // MARK: - Helpers

    private func copyWorkspaceWithFeedback(_ text: String) {
        MacFormat.copyToPasteboard(text)
        copyGen &+= 1
        let g = copyGen
        copiedWorkspacePath = true
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.25) {
            if copyGen == g {
                copiedWorkspacePath = false
            }
        }
    }

    private func trustCategoryCard<Content: View>(
        number: String,
        icon: String,
        title: String,
        subtitle: String,
        count: Int,
        @ViewBuilder content: () -> Content
    ) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 8) {
                Text(number)
                    .font(.system(size: 10, weight: .bold, design: .monospaced))
                    .foregroundStyle(AGTheme.blue)
                    .frame(width: 18, height: 18)
                    .background(RoundedRectangle(cornerRadius: 4).fill(AGTheme.pillBg))

                Image(systemName: icon)
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(AGTheme.blue)

                VStack(alignment: .leading, spacing: 1) {
                    Text(title)
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(AGTheme.textPrimary)
                    Text(subtitle)
                        .font(.system(size: 10.5))
                        .foregroundStyle(AGTheme.textMuted)
                }

                Spacer()

                Text("\(count)")
                    .font(.system(size: 10.5, weight: .semibold).monospacedDigit())
                    .foregroundStyle(count > 0 ? AGTheme.textPrimary : AGTheme.textMuted)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2)
                    .background(Capsule().fill(AGTheme.pillBg))
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 9)
            .background(AGTheme.inspectorBg)

            Rectangle().fill(AGTheme.divider).frame(height: 1)

            content()
        }
        .background(AGTheme.codeBg)
        .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 7, style: .continuous)
                .strokeBorder(AGTheme.codeBorder, lineWidth: 1)
        )
    }

    private func emptyCategoryRow(_ message: String) -> some View {
        Text(message)
            .font(.system(size: 11.5))
            .foregroundStyle(AGTheme.textMuted)
            .padding(.horizontal, 12)
            .padding(.vertical, 9)
    }

    private func cardRowDivider() -> some View {
        Rectangle().fill(AGTheme.divider.opacity(0.75)).frame(height: 1)
    }

    private func badgePill(_ text: String, color: Color) -> some View {
        Text(text)
            .font(.system(size: 9.5, weight: .semibold, design: .monospaced))
            .foregroundStyle(color)
            .padding(.horizontal, 5.5)
            .padding(.vertical, 2)
            .background(
                RoundedRectangle(cornerRadius: 4, style: .continuous)
                    .fill(color.opacity(0.14))
            )
    }

    private func selectableGrantRow<Content: View>(
        id: String,
        @ViewBuilder content: () -> Content
    ) -> some View {
        let isSelected = (selectedGrantID == id)
        return HStack(spacing: 8) {
            content()
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(isSelected ? AGTheme.selectedRowBg : Color.clear)
        .overlay(alignment: .leading) {
            if isSelected {
                Rectangle().fill(AGTheme.blue).frame(width: 3)
            }
        }
        .contentShape(Rectangle())
        .onTapGesture {
            toggleGrantSelection(id)
        }
        .id(id)
    }

    private func revokeButton(workspacePath: String, grantId: String) -> some View {
        Button {
            if selectedGrantID == grantId {
                selectedGrantID = nil
            }
            state.revokeProjectGrant(workspacePath: workspacePath, grantId: grantId)
        } label: {
            Text("Revoke")
                .font(.system(size: 10.5, weight: .medium))
                .foregroundStyle(AGTheme.red)
                .padding(.horizontal, 7)
                .padding(.vertical, 2.5)
                .background(
                    RoundedRectangle(cornerRadius: 4, style: .continuous)
                        .fill(AGTheme.red.opacity(0.12))
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 4, style: .continuous)
                        .strokeBorder(AGTheme.red.opacity(0.30), lineWidth: 1)
                )
        }
        .buttonStyle(.plain)
        .help("Revoke grant \(grantId)")
    }

    private func lifetimePillButton(
        label: String,
        active: Bool,
        workspacePath: String,
        grantId: String
    ) -> some View {
        Button {
            if !active {
                state.setHostCommandLifetime(workspacePath: workspacePath, grantId: grantId, lifetime: label)
            }
        } label: {
            Text(label)
                .font(.system(size: 10, weight: active ? .semibold : .regular, design: .monospaced))
                .foregroundStyle(active ? AGTheme.textPrimary : AGTheme.textMuted)
                .padding(.horizontal, 6)
                .padding(.vertical, 2)
                .background(
                    RoundedRectangle(cornerRadius: 4)
                        .fill(active ? AGTheme.selectedPillBg : Color.clear)
                )
        }
        .buttonStyle(.plain)
        .help("Set command lifetime to \(label)")
    }

    private func summaryKV(_ key: String, _ value: String, mono: Bool = false) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(key)
                .font(.system(size: 11, weight: .medium))
                .foregroundStyle(AGTheme.textMuted)
                .frame(width: 92, alignment: .trailing)
            Text(value)
                .font(mono ? .system(size: 11, design: .monospaced) : .system(size: 11.5))
                .foregroundStyle(AGTheme.textPrimary)
                .lineLimit(2)
            Spacer(minLength: 0)
        }
        .padding(.vertical, 2)
    }

    private func invariantRow(icon: String, color: Color, text: String) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: icon)
                .font(.system(size: 11))
                .foregroundStyle(color)
                .frame(width: 14)
                .padding(.top, 1.5)
            Text(text)
                .font(.system(size: 11))
                .foregroundStyle(AGTheme.textSecondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}
