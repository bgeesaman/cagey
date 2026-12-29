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

public struct TrustView: View {
    @ObservedObject public var state: AppState
    public let sessionWorkspacePath: String?
    public let searchQuery: String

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
        searchQuery: String = ""
    ) {
        self.state = state
        self.sessionWorkspacePath = sessionWorkspacePath
        self.searchQuery = searchQuery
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
        return list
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

            rightProjectSummaryPane
                .frame(width: 395)
        }
        .onChange(of: sessionWorkspacePath) { _, _ in
            confirmReset = false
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
        return trustCategoryCard(
            number: "1",
            icon: "network",
            title: "L7 Network Rules",
            subtitle: "Default 0 ms structured 403 in Steady mode unless matched below",
            count: rules.count
        ) {
            if rules.isEmpty {
                emptyCategoryRow("Zero outbound hosts allowed (blocked in Steady mode).")
            } else {
                ForEach(Array(rules.enumerated()), id: \.element.id) { idx, r in
                    let isFocused = (state.focusedTrustGrantID == r.id)
                    if idx > 0 { cardRowDivider() }
                    HStack(spacing: 8) {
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
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                    .background(isFocused ? AGTheme.selectedRowBg : Color.clear)
                    .overlay(alignment: .leading) {
                        if isFocused {
                            Rectangle().fill(AGTheme.blue).frame(width: 3)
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
                    HStack(spacing: 8) {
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
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                }

                if showLH, let grant = lh {
                    if !mounts.isEmpty { cardRowDivider() }
                    HStack(spacing: 8) {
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
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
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
                        HStack(spacing: 8) {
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
                        .padding(.horizontal, 12)
                        .padding(.vertical, 8)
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
                    HStack(spacing: 8) {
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
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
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
                    HStack(spacing: 8) {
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
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                }

                ForEach(Array(sshs.enumerated()), id: \.element.id) { idx, sh in
                    if !creds.isEmpty || idx > 0 { cardRowDivider() }
                    HStack(spacing: 8) {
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
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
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
                    HStack(spacing: 8) {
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
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                }
            }
        }
    }

    // MARK: - Right 395px Project Posture & Reset Pane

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

    private func revokeButton(workspacePath: String, grantId: String) -> some View {
        Button {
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
