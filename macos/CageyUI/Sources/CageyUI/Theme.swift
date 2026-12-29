import AppKit
import SwiftUI

/// Design tokens sampled directly from the official Google Antigravity documentation theme.
public enum AGTheme {
    private static func dynamicColor(
        darkHex: UInt32,
        lightHex: UInt32,
        alpha: CGFloat = 1.0
    ) -> NSColor {
        NSColor(name: nil) { appearance in
            let isDark = appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
            let hex = isDark ? darkHex : lightHex
            let r = CGFloat((hex >> 16) & 0xFF) / 255.0
            let g = CGFloat((hex >> 8) & 0xFF) / 255.0
            let b = CGFloat(hex & 0xFF) / 255.0
            return NSColor(srgbRed: r, green: g, blue: b, alpha: alpha)
        }
    }

    // MARK: - AppKit Window Chrome Surfaces

    /// Deep midnight-indigo top header / unified toolbar surface (`#12182A`).
    public static let nsToolbarBg = dynamicColor(darkHex: 0x12182A, lightHex: 0xEEF1F7)
    public static let toolbarBg = Color(nsColor: nsToolbarBg)
    public static let nsInspectorBg = dynamicColor(darkHex: 0x14161D, lightHex: 0xF5F7FB)

    // MARK: - SwiftUI Surfaces

    /// Left sidebar surface (`#111318`).
    public static let sidebarBg = Color(nsColor: dynamicColor(darkHex: 0x111318, lightHex: 0xF1F3F8))
    /// Main center table / canvas surface (`#121319`).
    public static let canvasBg = Color(nsColor: dynamicColor(darkHex: 0x121319, lightHex: 0xFFFFFF))
    /// Alternating subtle row stripe (`#151720`).
    public static let rowStripeBg = Color(nsColor: dynamicColor(darkHex: 0x151720, lightHex: 0xF8F9FC))
    /// Right detail inspector & card surface (`#14161D`).
    public static let inspectorBg = Color(nsColor: dynamicColor(darkHex: 0x14161D, lightHex: 0xF5F7FB))
    /// Code, JSON payload, YAML, and header table surface (`#161A24`).
    public static let codeBg = Color(nsColor: dynamicColor(darkHex: 0x161A24, lightHex: 0xFFFFFF))
    /// Pill tab track background (`#181B24`).
    public static let trackBg = Color(nsColor: dynamicColor(darkHex: 0x181B24, lightHex: 0xE7ECF4))
    /// Inline code / badge pill fill (`#212834`).
    public static let pillBg = Color(nsColor: dynamicColor(darkHex: 0x212834, lightHex: 0xE4EAF4))
    /// Selected pill / sidebar item fill (`#1C2230`).
    public static let selectedPillBg = Color(nsColor: dynamicColor(darkHex: 0x1C2230, lightHex: 0xFFFFFF))
    /// Selected table row fill (`#1D2434`).
    public static let selectedRowBg = Color(nsColor: dynamicColor(darkHex: 0x1D2434, lightHex: 0xE6EEFC))

    // MARK: - Structural Borders & Dividers

    /// 1px pane separator (`#222632`).
    public static let divider = Color(nsColor: dynamicColor(darkHex: 0x222632, lightHex: 0xD9DFE9))
    /// Code/card border (`#2A303E`).
    public static let codeBorder = Color(nsColor: dynamicColor(darkHex: 0x2A303E, lightHex: 0xD6DCE8))
    /// Selected pill border (`#3F4656`).
    public static let selectedPillBorder = Color(nsColor: dynamicColor(darkHex: 0x3F4656, lightHex: 0xC2CAD8))

    // MARK: - Typography

    /// Crisp primary text (`#F4F4F6`).
    public static let textPrimary = Color(nsColor: dynamicColor(darkHex: 0xF4F4F6, lightHex: 0x111318))
    /// Secondary body text (`#B8BAC4`).
    public static let textSecondary = Color(nsColor: dynamicColor(darkHex: 0xB8BAC4, lightHex: 0x4A5162))
    /// Muted / tertiary labels & timestamps (`#7A7F8E`).
    public static let textMuted = Color(nsColor: dynamicColor(darkHex: 0x7A7F8E, lightHex: 0x767E90))

    // MARK: - Official Antigravity Semantic Accents

    /// Antigravity ice-blue accent (`#8EBCFF`).
    public static let blue = Color(nsColor: dynamicColor(darkHex: 0x8EBCFF, lightHex: 0x1A73E8))
    /// Antigravity caution yellow (`#FDD663` — promoted host commands / pending tap).
    public static let yellow = Color(nsColor: dynamicColor(darkHex: 0xFDD663, lightHex: 0xC98A00))
    /// Antigravity mint green (`#81C995` — 2xx / verified / allowed).
    public static let mint = Color(nsColor: dynamicColor(darkHex: 0x81C995, lightHex: 0x188038))
    /// Antigravity sky cyan (`#8DD7FD`).
    public static let cyan = Color(nsColor: dynamicColor(darkHex: 0x8DD7FD, lightHex: 0x0277BD))
    /// Harmonized Google Dark-300 coral red (`#F28B82` — 4xx/5xx / denied / security alert).
    public static let red = Color(nsColor: dynamicColor(darkHex: 0xF28B82, lightHex: 0xD93025))

    /// Primary button fill & border styled for the Antigravity dark navy palette.
    public static let primaryBtnBg = Color(nsColor: dynamicColor(darkHex: 0x243656, lightHex: 0x1A73E8))
    public static let primaryBtnBorder = Color(nsColor: dynamicColor(darkHex: 0x4E73B5, lightHex: 0x1557B0))
    public static let primaryBtnText = Color(nsColor: dynamicColor(darkHex: 0xEAF2FF, lightHex: 0xFFFFFF))

    /// Destructive button fill & border for revocation / reset / removal confirmation.
    public static let dangerBtnBg = Color(nsColor: dynamicColor(darkHex: 0x3D1E24, lightHex: 0xD93025))
    public static let dangerBtnBorder = Color(nsColor: dynamicColor(darkHex: 0x8A3E48, lightHex: 0xB3261E))
    public static let dangerBtnText = Color(nsColor: dynamicColor(darkHex: 0xFFE3E0, lightHex: 0xFFFFFF))
}

// MARK: - Vector Harness Glyphs (agy, claude, codex, omp, pi)

/// Vector silhouette of the Google Antigravity delta-A mark.
public struct AntigravityMark: Shape {
    public init() {}

    public func path(in rect: CGRect) -> Path {
        let w = rect.width
        let h = rect.height
        let ox = rect.minX
        let oy = rect.minY
        func pt(_ x: CGFloat, _ y: CGFloat) -> CGPoint {
            CGPoint(x: ox + x * w, y: oy + y * h)
        }

        var p = Path()
        p.move(to: pt(0.50, 0.08))
        p.addQuadCurve(to: pt(0.90, 0.90), control: pt(0.75, 0.44))
        p.addQuadCurve(to: pt(0.75, 0.90), control: pt(0.83, 0.92))
        p.addQuadCurve(to: pt(0.50, 0.52), control: pt(0.64, 0.60))
        p.addQuadCurve(to: pt(0.25, 0.90), control: pt(0.36, 0.60))
        p.addQuadCurve(to: pt(0.10, 0.90), control: pt(0.17, 0.92))
        p.addQuadCurve(to: pt(0.50, 0.08), control: pt(0.25, 0.44))
        p.closeSubpath()
        return p
    }
}

/// Vector 8-ray starburst mark for Claude Code (`claude`).
public struct ClaudeBurstMark: Shape {
    public init() {}

    public func path(in rect: CGRect) -> Path {
        let cx = rect.midX
        let cy = rect.midY
        let outerR = min(rect.width, rect.height) * 0.46
        let innerR = outerR * 0.30
        var p = Path()
        let rays = 8
        for i in 0..<(rays * 2) {
            let angle = (Double(i) * Double.pi / Double(rays)) - Double.pi / 2.0
            let r = (i % 2 == 0) ? outerR : innerR
            let pt = CGPoint(x: cx + CGFloat(cos(angle)) * r, y: cy + CGFloat(sin(angle)) * r)
            if i == 0 {
                p.move(to: pt)
            } else {
                p.addLine(to: pt)
            }
        }
        p.closeSubpath()
        return p
    }
}

/// Vector hexagonal prompt mark for OpenAI Codex CLI (`codex`).
public struct CodexHexMark: Shape {
    public init() {}

    public func path(in rect: CGRect) -> Path {
        let cx = rect.midX
        let cy = rect.midY
        let r = min(rect.width, rect.height) * 0.45
        var p = Path()
        for i in 0..<6 {
            let angle = (Double(i) * Double.pi / 3.0) - Double.pi / 2.0
            let pt = CGPoint(x: cx + CGFloat(cos(angle)) * r, y: cy + CGFloat(sin(angle)) * r)
            if i == 0 {
                p.move(to: pt)
            } else {
                p.addLine(to: pt)
            }
        }
        p.closeSubpath()
        return p
    }
}

/// Vector mathematical Pi (`π`) glyph for `pi` and `omp` (Oh My Pi).
public struct PiGlyphShape: Shape {
    public init() {}

    public func path(in rect: CGRect) -> Path {
        let w = rect.width
        let h = rect.height
        let ox = rect.minX
        let oy = rect.minY
        func pt(_ x: CGFloat, _ y: CGFloat) -> CGPoint {
            CGPoint(x: ox + x * w, y: oy + y * h)
        }

        var p = Path()
        // Top bar of π
        p.addRoundedRect(
            in: CGRect(x: ox + 0.14 * w, y: oy + 0.20 * h, width: 0.72 * w, height: 0.14 * h),
            cornerSize: CGSize(width: 1.5, height: 1.5)
        )
        // Left leg
        p.move(to: pt(0.32, 0.30))
        p.addLine(to: pt(0.24, 0.84))
        p.addLine(to: pt(0.38, 0.84))
        p.addLine(to: pt(0.45, 0.30))
        p.closeSubpath()
        // Right leg with slight foot curve
        p.move(to: pt(0.60, 0.30))
        p.addLine(to: pt(0.60, 0.76))
        p.addQuadCurve(to: pt(0.76, 0.85), control: pt(0.60, 0.86))
        p.addLine(to: pt(0.82, 0.74))
        p.addQuadCurve(to: pt(0.73, 0.70), control: pt(0.74, 0.75))
        p.addLine(to: pt(0.73, 0.30))
        p.closeSubpath()
        return p
    }
}

/// Displays the clean vector harness mark on each session row (`agy`, `claude`, `codex`, `omp`, `pi`).
public struct AGProcessIcon: View {
    public let harness: String
    public let isSelected: Bool

    public init(harness: String, isSelected: Bool) {
        self.harness = harness
        self.isSelected = isSelected
    }

    private var accentColor: Color {
        if isSelected {
            return AGTheme.blue
        }
        switch harness.lowercased() {
        case "agy", "antigravity":
            return AGTheme.blue.opacity(0.88)
        case "claude":
            return Color(nsColor: NSColor(srgbRed: 0.91, green: 0.65, blue: 0.48, alpha: 0.92))
        case "codex":
            return AGTheme.mint.opacity(0.90)
        case "omp":
            return AGTheme.yellow.opacity(0.90)
        case "pi":
            return AGTheme.cyan.opacity(0.90)
        default:
            return AGTheme.textSecondary
        }
    }

    public var body: some View {
        let lower = harness.lowercased()
        let color = accentColor

        Group {
            if lower == "agy" || lower == "antigravity" {
                AntigravityMark()
                    .fill(color)
                    .frame(width: 12.5, height: 12.5)
            } else if lower.contains("claude") {
                ClaudeBurstMark()
                    .fill(color)
                    .frame(width: 12.5, height: 12.5)
            } else if lower.contains("codex") {
                ZStack {
                    CodexHexMark()
                        .stroke(color, lineWidth: 1.4)
                        .frame(width: 13, height: 13)
                    Circle()
                        .fill(color)
                        .frame(width: 3.6, height: 3.6)
                }
            } else if lower == "omp" {
                ZStack {
                    Circle()
                        .stroke(color, lineWidth: 1.25)
                        .frame(width: 13.5, height: 13.5)
                    PiGlyphShape()
                        .fill(color)
                        .frame(width: 9.5, height: 9.5)
                }
            } else if lower == "pi" {
                PiGlyphShape()
                    .fill(color)
                    .frame(width: 12.5, height: 12.5)
            } else {
                Image(systemName: "terminal")
                    .font(.system(size: 11.5, weight: .medium))
                    .foregroundStyle(color)
            }
        }
        .frame(width: 16, height: 16)
        .help("Harness: \(harness)")
    }
}

/// Maps agent tool names (`run_command`, `Bash`, `request_network_access`, MCP tools, etc.) to crisp SF Symbols.
public enum AGToolIcon {
    public static func symbol(for toolName: String) -> String {
        let t = toolName.lowercased().trimmingCharacters(in: .whitespacesAndNewlines)
        switch t {
        case "run_command", "bash", "shell", "exec", "execute_command":
            return "terminal"
        case "request_host_command":
            return "terminal.fill"
        case "request_network_access":
            return "network.badge.shield.half.filled"
        case "request_sandbox_mount":
            return "externaldrive.badge.plus"
        case "request_localhost_access":
            return "point.3.connected.trianglepath.dotted"
        case "request_credential_binding":
            return "key.radiowaves.forward"
        case "read_file", "read", "view_file", "view_file_outline", "view_code_item", "read_resource":
            return "doc.text"
        case "edit_file", "edit", "multi_edit", "multiedit", "apply_patch", "replace_file_content", "multi_replace_file_content", "patch_file":
            return "square.and.pencil"
        case "write_file", "write", "create_file", "notebookedit":
            return "doc.badge.plus"
        case "delete_file", "remove_file":
            return "trash"
        case "grep_search", "grep", "glob", "find", "find_by_name", "codebase_search", "search", "ripgrep":
            return "magnifyingglass"
        case "list_dir", "ls", "list_directory", "list_resources":
            return "folder"
        case "search_web", "webfetch", "websearch", "read_url_content", "web_fetch", "browser":
            return "globe"
        case "update_steps", "task_boundary", "todo_write", "todowrite":
            return "checklist"
        case "ask_question", "notify_user":
            return "questionmark.bubble"
        case "invoke_subagent", "define_subagent", "manage_subagents", "swarm", "run_workflow", "task":
            return "arrow.triangle.branch"
        case "send_message":
            return "paperplane"
        case "manage_task", "command_status":
            return "gearshape"
        case "schedule":
            return "clock"
        case "call_mcp_tool":
            return "puzzlepiece.extension"
        default:
            if t.hasPrefix("mcp__") || t.hasPrefix("mcp:") { return "puzzlepiece.extension" }
            if t.contains("network") { return "network" }
            if t.contains("mount") { return "externaldrive" }
            if t.contains("credential") || t.contains("secret") { return "key" }
            if t.contains("read") || t.contains("view") { return "doc.text" }
            if t.contains("edit") || t.contains("patch") || t.contains("replace") { return "square.and.pencil" }
            if t.contains("write") || t.contains("create") { return "doc.badge.plus" }
            if t.contains("search") || t.contains("grep") || t.contains("find") { return "magnifyingglass" }
            if t.contains("command") || t.contains("bash") || t.contains("shell") { return "terminal" }
            return "wrench"
        }
    }
}

/// Pill-style segmented tab control modeled directly on the official Antigravity docs tab bar.
public struct AGPillTabs<SelectionValue: Hashable>: View {
    public let items: [(title: String, value: SelectionValue)]
    @Binding public var selection: SelectionValue

    public init(
        items: [(title: String, value: SelectionValue)],
        selection: Binding<SelectionValue>
    ) {
        self.items = items
        self._selection = selection
    }

    public var body: some View {
        HStack(spacing: 3) {
            ForEach(Array(items.enumerated()), id: \.offset) { _, item in
                let isSelected = (selection == item.value)
                Button {
                    selection = item.value
                } label: {
                    Text(item.title)
                        .font(.system(size: 11, weight: isSelected ? .medium : .regular))
                        .foregroundStyle(isSelected ? AGTheme.textPrimary : AGTheme.textMuted)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 4)
                        .padding(.horizontal, 8)
                        .background(
                            RoundedRectangle(cornerRadius: 6, style: .continuous)
                                .fill(isSelected ? AGTheme.selectedPillBg : Color.clear)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 6, style: .continuous)
                                .strokeBorder(
                                    isSelected ? AGTheme.selectedPillBorder : Color.clear,
                                    lineWidth: 1
                                )
                        )
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }
        }
        .padding(3)
        .background(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(AGTheme.trackBg)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .strokeBorder(AGTheme.divider, lineWidth: 1)
        )
    }
}

/// Clean Antigravity slate-blue primary action button style.
public struct AGPrimaryButtonStyle: ButtonStyle {
    public init() {}

    public func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 12, weight: .medium))
            .foregroundStyle(AGTheme.primaryBtnText)
            .padding(.horizontal, 11)
            .padding(.vertical, 4)
            .background(
                RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .fill(AGTheme.primaryBtnBg.opacity(configuration.isPressed ? 0.75 : 1.0))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .strokeBorder(AGTheme.primaryBtnBorder, lineWidth: 1)
            )
            .contentShape(Rectangle())
    }
}

/// Pure-SwiftUI secondary button style (avoids NSButton first-mouse click swallowing inside .nonactivatingPanel).
public struct AGSecondaryButtonStyle: ButtonStyle {
    public init() {}

    public func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 12, weight: .medium))
            .foregroundStyle(AGTheme.textPrimary)
            .padding(.horizontal, 11)
            .padding(.vertical, 4)
            .background(
                RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .fill(AGTheme.pillBg.opacity(configuration.isPressed ? 0.65 : 1.0))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .strokeBorder(AGTheme.selectedPillBorder, lineWidth: 1)
            )
            .contentShape(Rectangle())
    }
}

/// Clean Antigravity destructive action button style (used for Revoke / Reset / Rule Removal).
public struct AGDestructiveButtonStyle: ButtonStyle {
    public init() {}

    public func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 12, weight: .medium))
            .foregroundStyle(AGTheme.dangerBtnText)
            .padding(.horizontal, 11)
            .padding(.vertical, 3.5)
            .background(
                RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .fill(AGTheme.dangerBtnBg.opacity(configuration.isPressed ? 0.78 : 1.0))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .strokeBorder(AGTheme.dangerBtnBorder, lineWidth: 1)
            )
    }
}

/// Non-activating, click-through floating tooltip panel for long-hovering (2.0s) over truncated Target commands/URLs.
@MainActor
public final class AGHoverTooltipController {
    public static let shared = AGHoverTooltipController()

    private var panel: NSPanel?
    private var pendingTask: Task<Void, Never>?
    private var activeToken: UUID?

    private init() {}

    public func schedule(text: String, token: UUID, delaySeconds: Double = 2.0) {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed != "—" else {
            cancel(token: token)
            return
        }

        pendingTask?.cancel()
        if activeToken != token {
            panel?.orderOut(nil)
        }
        activeToken = token

        pendingTask = Task { @MainActor [weak self] in
            let ns = UInt64(max(0.1, delaySeconds) * 1_000_000_000)
            try? await Task.sleep(nanoseconds: ns)
            guard !Task.isCancelled, let self = self, self.activeToken == token else {
                return
            }
            self.present(text: trimmed)
        }
    }

    public func cancel(token: UUID) {
        guard activeToken == token else { return }
        pendingTask?.cancel()
        pendingTask = nil
        activeToken = nil
        panel?.orderOut(nil)
    }

    private func present(text: String) {
        let maxW: CGFloat = 540
        let font = NSFont.monospacedSystemFont(ofSize: 11, weight: .regular)
        let singleLineW = ceil((text as NSString).size(withAttributes: [.font: font]).width) + 24
        let targetW = min(maxW, max(120, singleLineW))

        let content = Text(text)
            .font(.system(size: 11, design: .monospaced))
            .foregroundStyle(AGTheme.textPrimary)
            .multilineTextAlignment(.leading)
            .lineLimit(16)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.horizontal, 10)
            .padding(.vertical, 7)
            .frame(width: targetW, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .fill(AGTheme.codeBg)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .strokeBorder(AGTheme.selectedPillBorder, lineWidth: 1)
            )

        let hosting = NSHostingView(rootView: content)
        hosting.appearance = NSAppearance(named: .darkAqua)
        hosting.frame = NSRect(x: 0, y: 0, width: targetW, height: 400)
        hosting.layoutSubtreeIfNeeded()
        let fit = hosting.fittingSize
        let size = NSSize(width: targetW, height: max(28, fit.height))
        hosting.frame = NSRect(origin: .zero, size: size)

        let p: NSPanel
        if let existing = panel {
            p = existing
        } else {
            let created = NSPanel(
                contentRect: NSRect(origin: .zero, size: size),
                styleMask: [.borderless, .nonactivatingPanel],
                backing: .buffered,
                defer: false
            )
            created.isOpaque = false
            created.backgroundColor = .clear
            created.hasShadow = true
            created.level = .popUpMenu
            created.ignoresMouseEvents = true
            created.hidesOnDeactivate = true
            created.isReleasedWhenClosed = false
            created.appearance = NSAppearance(named: .darkAqua)
            self.panel = created
            p = created
        }

        p.contentView = hosting
        p.setContentSize(size)

        let mouse = NSEvent.mouseLocation
        let screen = NSScreen.screens.first(where: { NSMouseInRect(mouse, $0.frame, false) }) ?? NSScreen.main ?? NSScreen.screens.first
        var origin = NSPoint(x: mouse.x + 8, y: mouse.y - size.height - 14)
        if let vf = screen?.visibleFrame {
            if origin.x + size.width > vf.maxX - 8 {
                origin.x = max(vf.minX + 8, vf.maxX - size.width - 8)
            }
            if origin.x < vf.minX + 8 {
                origin.x = vf.minX + 8
            }
            if origin.y < vf.minY + 8 {
                origin.y = min(vf.maxY - size.height - 8, mouse.y + 18)
            }
        }
        p.setFrameOrigin(origin)
        p.orderFrontRegardless()
    }
}

private struct AGDelayedTooltipModifier: ViewModifier {
    let text: String
    let delay: Double
    @State private var token = UUID()

    func body(content: Content) -> some View {
        content
            .onHover { inside in
                if inside {
                    AGHoverTooltipController.shared.schedule(text: text, token: token, delaySeconds: delay)
                } else {
                    AGHoverTooltipController.shared.cancel(token: token)
                }
            }
            .onDisappear {
                AGHoverTooltipController.shared.cancel(token: token)
            }
    }
}

extension View {
    public func agDelayedTooltip(_ text: String, delay: Double = 2.0) -> some View {
        modifier(AGDelayedTooltipModifier(text: text, delay: delay))
    }
}
