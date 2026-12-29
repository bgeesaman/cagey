import SwiftUI

public struct ProposalsView: View {
    public let proposals: [RuleProposalRow]
    public let onReview: (String, Bool) -> Void

    @State private var selectedProposalID: String?

    public init(
        proposals: [RuleProposalRow],
        initialSelectedID: String? = nil,
        onReview: @escaping (String, Bool) -> Void
    ) {
        self.proposals = proposals
        self._selectedProposalID = State(initialValue: initialSelectedID ?? proposals.first?.id)
        self.onReview = onReview
    }

    private var activeProposal: RuleProposalRow? {
        if let id = selectedProposalID,
           let match = proposals.first(where: { $0.id == id }) {
            return match
        }
        return proposals.first
    }

    public var body: some View {
        if proposals.isEmpty {
            VStack(spacing: 8) {
                Image(systemName: "doc.badge.gearshape")
                    .font(.system(size: 28, weight: .light))
                    .foregroundStyle(AGTheme.textMuted)
                Text("No Rule Proposals")
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(AGTheme.textSecondary)
                Text("Rule additions and removals proposed via cagey mcp --forensics appear here for reversible review.")
                    .font(.system(size: 11.5))
                    .foregroundStyle(AGTheme.textMuted)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 360)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(AGTheme.canvasBg)
        } else {
            HStack(spacing: 0) {
                ScrollView {
                    LazyVStack(spacing: 0) {
                        ForEach(Array(proposals.enumerated()), id: \.element.id) { idx, prop in
                            proposalListRow(prop, striped: idx % 2 == 1)
                        }
                    }
                }
                .frame(minWidth: 310, idealWidth: 355, maxWidth: 410)
                .background(AGTheme.canvasBg)

                Rectangle()
                    .fill(AGTheme.divider)
                    .frame(width: 1)

                if let prop = activeProposal {
                    proposalDetailPane(prop)
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                        .background(AGTheme.inspectorBg)
                }
            }
        }
    }

    private func statusDotColor(_ status: String) -> Color {
        switch status {
        case "pending": return AGTheme.yellow
        case "approved": return AGTheme.mint
        default: return AGTheme.textMuted
        }
    }

    private func displayRuleID(for prop: RuleProposalRow) -> String {
        if let t = prop.targetRuleId, !t.isEmpty {
            return t
        }
        return extractRuleID(from: prop.ruleYaml)
    }

    @ViewBuilder
    private func kindBadge(_ prop: RuleProposalRow) -> some View {
        let isRemove = prop.isRemoval
        Text(isRemove ? "REMOVE" : "ADD")
            .font(.system(size: 9.5, weight: .semibold, design: .monospaced))
            .foregroundStyle(isRemove ? AGTheme.red : AGTheme.mint)
            .padding(.horizontal, 5)
            .padding(.vertical, 1.5)
            .background(
                RoundedRectangle(cornerRadius: 4, style: .continuous)
                    .fill((isRemove ? AGTheme.red : AGTheme.mint).opacity(0.14))
            )
    }

    private func proposalListRow(_ prop: RuleProposalRow, striped: Bool) -> some View {
        let isSelected = (activeProposal?.id == prop.id)
        let dotColor = statusDotColor(prop.status)

        return Button {
            selectedProposalID = prop.id
        } label: {
            HStack(alignment: .top, spacing: 10) {
                Circle()
                    .fill(dotColor)
                    .frame(width: 7, height: 7)
                    .padding(.top, 5)

                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 6) {
                        kindBadge(prop)
                        Text(displayRuleID(for: prop))
                            .font(.system(size: 12, weight: .medium, design: .monospaced))
                            .foregroundStyle(AGTheme.textPrimary)
                            .lineLimit(1)
                        Spacer()
                        Text(prop.status.capitalized)
                            .font(.system(size: 11))
                            .foregroundStyle(AGTheme.textSecondary)
                    }

                    Text(prop.rationale)
                        .font(.system(size: 11.5))
                        .foregroundStyle(AGTheme.textSecondary)
                        .lineLimit(2)
                        .multilineTextAlignment(.leading)

                    HStack(spacing: 6) {
                        Text(MacFormat.relativeOrShortTimestamp(prop.createdAt))
                            .font(.system(size: 10.5).monospacedDigit())
                            .foregroundStyle(AGTheme.textMuted)
                        if let ws = prop.workspacePath, !ws.isEmpty {
                            Text("• \((ws as NSString).lastPathComponent)")
                                .font(.system(size: 10.5))
                                .foregroundStyle(AGTheme.textMuted)
                                .lineLimit(1)
                        }
                    }
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 9)
            .frame(maxWidth: .infinity, alignment: .leading)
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
        .contextMenu {
            proposalContextMenu(prop)
        }
    }

    @ViewBuilder
    private func proposalContextMenu(_ prop: RuleProposalRow) -> some View {
        let isRemove = prop.isRemoval
        switch prop.status {
        case "pending":
            Button(isRemove ? "Approve & Remove Rule" : "Approve & Save Rule") {
                onReview(prop.id, true)
            }
            Button("Dismiss") {
                onReview(prop.id, false)
            }
        case "approved":
            Button(isRemove ? "Undo & Restore Rule" : "Dismiss & Remove Rule") {
                onReview(prop.id, false)
            }
        case "dismissed":
            Button(isRemove ? "Approve & Remove Rule" : "Approve & Save Rule") {
                onReview(prop.id, true)
            }
        default:
            EmptyView()
        }
        Divider()
        Button("Copy Rule YAML") {
            MacFormat.copyToPasteboard(prop.ruleYaml)
        }
    }

    private func proposalDetailPane(_ prop: RuleProposalRow) -> some View {
        let isRemove = prop.isRemoval
        return VStack(alignment: .leading, spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    VStack(alignment: .leading, spacing: 4) {
                        HStack(spacing: 8) {
                            Circle()
                                .fill(statusDotColor(prop.status))
                                .frame(width: 8, height: 8)
                            kindBadge(prop)
                            Text(displayRuleID(for: prop))
                                .font(.system(size: 14, weight: .semibold, design: .monospaced))
                                .foregroundStyle(AGTheme.textPrimary)
                            Spacer()
                            Text(prop.status.capitalized)
                                .font(.system(size: 11.5, weight: .medium))
                                .foregroundStyle(AGTheme.textSecondary)
                        }
                        Text("\(isRemove ? "Proposed rule removal" : "Proposed new rule") via \(prop.proposedBy) • \(MacFormat.relativeOrShortTimestamp(prop.createdAt))")
                            .font(.system(size: 11.5))
                            .foregroundStyle(AGTheme.textMuted)
                    }

                    VStack(alignment: .leading, spacing: 6) {
                        Text("Rationale")
                            .font(.system(size: 11, weight: .semibold))
                            .foregroundStyle(AGTheme.textSecondary)
                        Text(prop.rationale)
                            .font(.system(size: 12.5))
                            .foregroundStyle(AGTheme.textPrimary)
                            .textSelection(.enabled)
                    }

                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Text(isRemove ? "Target Rule to Remove (YAML)" : "Rule Definition (YAML)")
                                .font(.system(size: 11, weight: .semibold))
                                .foregroundStyle(AGTheme.textSecondary)
                            Spacer()
                            Button {
                                MacFormat.copyToPasteboard(prop.ruleYaml)
                            } label: {
                                Label("Copy", systemImage: "doc.on.doc")
                                    .font(.system(size: 11))
                                    .foregroundStyle(AGTheme.blue)
                            }
                            .buttonStyle(.borderless)
                        }

                        Text(prop.ruleYaml.trimmingCharacters(in: .whitespacesAndNewlines))
                            .font(.system(size: 11.5, design: .monospaced))
                            .foregroundStyle(AGTheme.textPrimary)
                            .textSelection(.enabled)
                            .padding(12)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(AGTheme.codeBg)
                            .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
                            .overlay(
                                RoundedRectangle(cornerRadius: 6, style: .continuous)
                                    .strokeBorder(isRemove ? AGTheme.red.opacity(0.32) : AGTheme.codeBorder, lineWidth: 1)
                            )
                    }
                }
                .padding(18)
            }

            Rectangle().fill(AGTheme.divider).frame(height: 1)
            proposalFooterBar(prop)
        }
    }

    @ViewBuilder
    private func proposalFooterBar(_ prop: RuleProposalRow) -> some View {
        let isRemove = prop.isRemoval
        HStack {
            switch prop.status {
            case "pending":
                Text(isRemove
                     ? "Rule remains active until removal is approved."
                     : "Pending rules remain inactive until approved.")
                    .font(.system(size: 11))
                    .foregroundStyle(AGTheme.textMuted)
                Spacer()
                Button("Dismiss") {
                    onReview(prop.id, false)
                }
                if isRemove {
                    Button("Approve & Remove Rule") {
                        onReview(prop.id, true)
                    }
                    .buttonStyle(AGDestructiveButtonStyle())
                } else {
                    Button("Approve & Save Rule") {
                        onReview(prop.id, true)
                    }
                    .buttonStyle(AGPrimaryButtonStyle())
                }

            case "approved":
                Text(isRemove
                     ? "Approved — rule was removed (click Undo to restore)."
                     : "Approved — rule is active (click Undo to revoke).")
                    .font(.system(size: 11))
                    .foregroundStyle(AGTheme.textMuted)
                Spacer()
                if isRemove {
                    Button("Undo & Restore Rule") {
                        onReview(prop.id, false)
                    }
                    .buttonStyle(AGPrimaryButtonStyle())
                } else {
                    Button("Dismiss & Remove Rule") {
                        onReview(prop.id, false)
                    }
                    .buttonStyle(AGDestructiveButtonStyle())
                }

            case "dismissed":
                Text(isRemove
                     ? "Dismissed — rule was kept active."
                     : "Dismissed — rule was not added.")
                    .font(.system(size: 11))
                    .foregroundStyle(AGTheme.textMuted)
                Spacer()
                if isRemove {
                    Button("Redo & Remove Rule") {
                        onReview(prop.id, true)
                    }
                    .buttonStyle(AGDestructiveButtonStyle())
                } else {
                    Button("Redo & Save Rule") {
                        onReview(prop.id, true)
                    }
                    .buttonStyle(AGPrimaryButtonStyle())
                }

            default:
                EmptyView()
            }
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 12)
    }

    private func extractRuleID(from yaml: String) -> String {
        for line in yaml.split(separator: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("id:") {
                return trimmed.dropFirst(3).trimmingCharacters(in: .whitespacesAndNewlines).trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
            }
        }
        return "rule-proposal"
    }
}
