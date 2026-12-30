import AppKit
import SwiftUI

// MARK: - Pure AppKit First-Mouse Button (Immune to SwiftUI / Non-Key Window Click Swallowing)

public enum AGClickButtonRole {
    case primary
    case secondary
}

@MainActor
private final class FirstMouseAppKitButtonView: NSView {
    var title: String {
        didSet {
            if oldValue != title {
                invalidateIntrinsicContentSize()
                needsDisplay = true
            }
        }
    }
    var role: AGClickButtonRole {
        didSet { needsDisplay = true }
    }
    var onClick: (() -> Void)?

    private var isHovered = false
    private var isPressed = false
    private var trackingAreaRef: NSTrackingArea?

    init(title: String, role: AGClickButtonRole, onClick: (() -> Void)?) {
        self.title = title
        self.role = role
        self.onClick = onClick
        super.init(frame: .zero)
        self.wantsLayer = true
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    override func acceptsFirstMouse(for event: NSEvent?) -> Bool {
        true
    }

    override var mouseDownCanMoveWindow: Bool {
        false
    }

    private var titleAttributes: [NSAttributedString.Key: Any] {
        let font = NSFont.systemFont(ofSize: 12, weight: .medium)
        let textColor: NSColor
        switch role {
        case .primary:
            textColor = NSColor(srgbRed: 0xEA / 255.0, green: 0xF2 / 255.0, blue: 0xFF / 255.0, alpha: 1.0)
        case .secondary:
            textColor = NSColor(srgbRed: 0xF4 / 255.0, green: 0xF4 / 255.0, blue: 0xF6 / 255.0, alpha: 1.0)
        }
        return [
            .font: font,
            .foregroundColor: textColor,
        ]
    }

    override var intrinsicContentSize: NSSize {
        let textSize = (title as NSString).size(withAttributes: titleAttributes)
        return NSSize(width: ceil(textSize.width) + 24, height: max(26, ceil(textSize.height) + 10))
    }

    override func updateTrackingAreas() {
        super.updateTrackingAreas()
        if let existing = trackingAreaRef {
            removeTrackingArea(existing)
        }
        let area = NSTrackingArea(
            rect: bounds,
            options: [.mouseEnteredAndExited, .activeAlways, .inVisibleRect],
            owner: self,
            userInfo: nil
        )
        addTrackingArea(area)
        trackingAreaRef = area
    }

    override func mouseEntered(with event: NSEvent) {
        isHovered = true
        needsDisplay = true
    }

    override func mouseExited(with event: NSEvent) {
        isHovered = false
        needsDisplay = true
    }

    override func resetCursorRects() {
        addCursorRect(bounds, cursor: .pointingHand)
    }

    override func mouseDown(with event: NSEvent) {
        if let win = self.window, !win.isKeyWindow {
            NSApp.activate(ignoringOtherApps: true)
            win.makeKeyAndOrderFront(nil)
        }
        isPressed = true
        needsDisplay = true
    }

    override func mouseDragged(with event: NSEvent) {
        let localPt = convert(event.locationInWindow, from: nil)
        let inside = bounds.insetBy(dx: -6, dy: -6).contains(localPt)
        if isPressed != inside {
            isPressed = inside
            needsDisplay = true
        }
    }

    override func mouseUp(with event: NSEvent) {
        let wasPressed = isPressed
        isPressed = false
        needsDisplay = true
        let localPt = convert(event.locationInWindow, from: nil)
        if wasPressed && bounds.insetBy(dx: -6, dy: -6).contains(localPt) {
            onClick?()
        }
    }

    override func draw(_ dirtyRect: NSRect) {
        let rect = bounds.insetBy(dx: 0.5, dy: 0.5)
        guard rect.width > 1, rect.height > 1 else { return }

        let fill: NSColor
        let stroke: NSColor
        switch role {
        case .primary:
            if isPressed {
                fill = NSColor(srgbRed: 0x1B / 255.0, green: 0x2A / 255.0, blue: 0x44 / 255.0, alpha: 1.0)
            } else if isHovered {
                fill = NSColor(srgbRed: 0x2D / 255.0, green: 0x44 / 255.0, blue: 0x6C / 255.0, alpha: 1.0)
            } else {
                fill = NSColor(srgbRed: 0x24 / 255.0, green: 0x36 / 255.0, blue: 0x56 / 255.0, alpha: 1.0)
            }
            stroke = NSColor(srgbRed: 0x4E / 255.0, green: 0x73 / 255.0, blue: 0xB5 / 255.0, alpha: 1.0)
        case .secondary:
            if isPressed {
                fill = NSColor(srgbRed: 0x18 / 255.0, green: 0x1D / 255.0, blue: 0x27 / 255.0, alpha: 1.0)
            } else if isHovered {
                fill = NSColor(srgbRed: 0x2B / 255.0, green: 0x34 / 255.0, blue: 0x44 / 255.0, alpha: 1.0)
            } else {
                fill = NSColor(srgbRed: 0x21 / 255.0, green: 0x28 / 255.0, blue: 0x34 / 255.0, alpha: 1.0)
            }
            stroke = NSColor(srgbRed: 0x3F / 255.0, green: 0x46 / 255.0, blue: 0x56 / 255.0, alpha: 1.0)
        }

        let path = NSBezierPath(roundedRect: rect, xRadius: 6, yRadius: 6)
        fill.setFill()
        path.fill()
        stroke.setStroke()
        path.lineWidth = 1.0
        path.stroke()

        let attrs = titleAttributes
        let textSize = (title as NSString).size(withAttributes: attrs)
        let textOrigin = NSPoint(
            x: floor((bounds.width - textSize.width) / 2.0),
            y: floor((bounds.height - textSize.height) / 2.0)
        )
        (title as NSString).draw(at: textOrigin, withAttributes: attrs)
    }
}

@MainActor
public struct AGFirstMouseButton: NSViewRepresentable {
    public let title: String
    public let role: AGClickButtonRole
    public let action: () -> Void

    public init(_ title: String, role: AGClickButtonRole, action: @escaping () -> Void) {
        self.title = title
        self.role = role
        self.action = action
    }

    public func makeNSView(context: Context) -> NSView {
        let v = FirstMouseAppKitButtonView(title: title, role: role, onClick: action)
        v.setContentHuggingPriority(.required, for: .horizontal)
        v.setContentHuggingPriority(.required, for: .vertical)
        v.setContentCompressionResistancePriority(.required, for: .horizontal)
        v.setContentCompressionResistancePriority(.required, for: .vertical)
        return v
    }

    public func updateNSView(_ nsView: NSView, context: Context) {
        guard let btn = nsView as? FirstMouseAppKitButtonView else { return }
        btn.title = title
        btn.role = role
        btn.onClick = action
    }
}

// MARK: - First-Mouse Radio Preset Row for 1-Click Match Granularity Selection

public struct MatchGranularityOption: Identifiable, Equatable, Sendable {
    public let id: String
    public let label: String
    public let ruleSpec: String
    public let isPassthroughOriginal: Bool
    public let hostOverride: String?
    public let portOverride: Int?
    public let methodsOverride: [String]? // nil => ANY HTTP method
    public let pathOverride: String

    private static let disallowedSingleWildcardParents: Set<String> = [
        "com", "org", "net", "io", "dev", "app", "ai", "edu", "gov", "mil",
        "co.uk", "org.uk", "com.au", "co.jp", "com.br", "ca", "de", "fr", "uk",
    ]

    public static func narrowServiceWildcard(for hosts: [String]) -> String? {
        guard !hosts.isEmpty else { return nil }
        var candidate: String? = nil
        for h in hosts {
            let clean = h.lowercased().trimmingCharacters(in: .whitespacesAndNewlines)
            if clean.hasPrefix("*.") || clean.isEmpty {
                return nil
            }
            let labels = clean.split(separator: ".").map(String.init)
            guard labels.count >= 3 else { return nil }
            let parent = labels.dropFirst().joined(separator: ".")
            if disallowedSingleWildcardParents.contains(parent) {
                return nil
            }
            let wild = "*." + parent
            if let existing = candidate, existing != wild {
                return nil
            }
            candidate = wild
        }
        return candidate
    }

    public static func buildPresets(
        hosts: [String],
        port: Int,
        methods: [String],
        rawPath: String,
        isHTTPPrompt: Bool,
        isCredentialPinOnly: Bool = false
    ) -> [MatchGranularityOption] {
        let cleanHosts = hosts
            .map { $0.lowercased().trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty && $0 != "unknown" }
        guard let primaryHost = cleanHosts.first else { return [] }

        let hostsDisplay = cleanHosts.count > 1 ? cleanHosts.joined(separator: ", ") : primaryHost
        let singleHostOverride: String? = cleanHosts.count == 1 ? primaryHost : nil
        let reqMethods = methods
            .map { $0.uppercased().trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty && $0 != "CONNECT" }

        var reqPath = rawPath.trimmingCharacters(in: .whitespacesAndNewlines)
        if reqPath.isEmpty {
            reqPath = isHTTPPrompt ? "/**" : "/**"
        } else if isHTTPPrompt {
            if let qIdx = reqPath.firstIndex(of: "?") {
                let prefix = String(reqPath[..<qIdx])
                reqPath = prefix.isEmpty ? "/" : prefix
            }
            if reqPath == "/" {
                reqPath = "/**"
            }
        }

        let effMethods = (isHTTPPrompt && reqMethods.isEmpty) ? ["GET"] : reqMethods
        let methodsJoined = effMethods.isEmpty ? "NONE" : effMethods.joined(separator: ", ")

        var list: [MatchGranularityOption] = []
        var seenSpecs = Set<String>()

        func appendUnique(_ opt: MatchGranularityOption) {
            let dedupKey = "\(opt.hostOverride ?? hostsDisplay)|\(opt.portOverride ?? 0)|\(opt.methodsOverride?.joined(separator: ",") ?? "ANY")|\(opt.pathOverride)|\(opt.isPassthroughOriginal && isCredentialPinOnly ? "PINONLY" : "RULE")"
            if !seenSpecs.contains(dedupKey) {
                seenSpecs.insert(dedupKey)
                list.append(opt)
            }
        }

        // 1. Requested / Exact literal request
        if isCredentialPinOnly && effMethods.isEmpty {
            appendUnique(MatchGranularityOption(
                id: "requested",
                label: "Credential pin only",
                ruleSpec: "Pin \(hostsDisplay) (no L7 rule)",
                isPassthroughOriginal: true,
                hostOverride: singleHostOverride,
                portOverride: nil,
                methodsOverride: nil,
                pathOverride: "/**"
            ))
        } else if isHTTPPrompt {
            appendUnique(MatchGranularityOption(
                id: "requested",
                label: reqPath == "/**" ? "All \(methodsJoined) to host" : "Exact path",
                ruleSpec: "[\(methodsJoined)] \(hostsDisplay)\(reqPath)",
                isPassthroughOriginal: false,
                hostOverride: primaryHost,
                portOverride: nil,
                methodsOverride: effMethods,
                pathOverride: reqPath
            ))
        } else {
            appendUnique(MatchGranularityOption(
                id: "requested",
                label: reqPath == "/**" ? "Requested" : "Exact path",
                ruleSpec: "[\(methodsJoined)] \(hostsDisplay)\(reqPath)",
                isPassthroughOriginal: true,
                hostOverride: singleHostOverride,
                portOverride: nil,
                methodsOverride: effMethods,
                pathOverride: reqPath
            ))
        }

        // 2. First-segment path prefix (e.g. `/v1/projects/123` -> `/v1/**`)
        if reqPath != "/**" && reqPath != "/" && !effMethods.isEmpty {
            let cleanSegs = reqPath.split(separator: "/").filter { !$0.isEmpty && !$0.contains("*") }
            if cleanSegs.count >= 2 {
                let prefixGlob = "/" + String(cleanSegs[0]) + "/**"
                appendUnique(MatchGranularityOption(
                    id: "path_prefix",
                    label: "Path prefix (\(prefixGlob))",
                    ruleSpec: "[\(methodsJoined)] \(hostsDisplay)\(prefixGlob)",
                    isPassthroughOriginal: false,
                    hostOverride: singleHostOverride,
                    portOverride: nil,
                    methodsOverride: effMethods,
                    pathOverride: prefixGlob
                ))
            }
        }

        // 3. Requested method(s) widened to entire host `/**` (skip if GET/HEAD, since "All GETs to host" covers [GET, HEAD])
        let isPureGetOrHead = !effMethods.isEmpty && Set(effMethods).isSubset(of: ["GET", "HEAD"])
        if !effMethods.isEmpty && !isPureGetOrHead && reqPath != "/**" {
            appendUnique(MatchGranularityOption(
                id: "methods_host",
                label: "All \(methodsJoined) to host",
                ruleSpec: "[\(methodsJoined)] \(hostsDisplay)/**",
                isPassthroughOriginal: false,
                hostOverride: singleHostOverride,
                portOverride: nil,
                methodsOverride: effMethods,
                pathOverride: "/**"
            ))
        }

        // 4. All GETs (& HEAD) to this host `/**`
        appendUnique(MatchGranularityOption(
            id: "all_gets_host",
            label: "All GETs to host",
            ruleSpec: "[GET, HEAD] \(hostsDisplay)/**",
            isPassthroughOriginal: false,
            hostOverride: singleHostOverride,
            portOverride: nil,
            methodsOverride: ["GET", "HEAD"],
            pathOverride: "/**"
        ))

        // 5. All GETs to exact path (when path is specific)
        if reqPath != "/**" && reqPath != "/" && !reqPath.hasSuffix("/**") {
            appendUnique(MatchGranularityOption(
                id: "all_gets_path",
                label: "All GETs to path",
                ruleSpec: "[GET, HEAD] \(hostsDisplay)\(reqPath)",
                isPassthroughOriginal: false,
                hostOverride: singleHostOverride,
                portOverride: nil,
                methodsOverride: ["GET", "HEAD"],
                pathOverride: reqPath
            ))
        }

        // 6. All requests (any HTTP method) to this host `/**`
        appendUnique(MatchGranularityOption(
            id: "any_host",
            label: "All requests to host",
            ruleSpec: "[ANY] \(hostsDisplay)/**",
            isPassthroughOriginal: false,
            hostOverride: singleHostOverride,
            portOverride: nil,
            methodsOverride: nil,
            pathOverride: "/**"
        ))

        // 7. All requests restricted to `HOST:PORT` (when single host)
        if cleanHosts.count == 1 && port > 0 {
            appendUnique(MatchGranularityOption(
                id: "any_host_port",
                label: "All to host:\(port)",
                ruleSpec: "[ANY] \(primaryHost):\(port)/**",
                isPassthroughOriginal: false,
                hostOverride: primaryHost,
                portOverride: port,
                methodsOverride: nil,
                pathOverride: "/**"
            ))
        }

        // 8. Narrow service domain wildcard (e.g. `*.googleapis.com`, `*.amazonaws.com`)
        if let wild = narrowServiceWildcard(for: cleanHosts) {
            appendUnique(MatchGranularityOption(
                id: "wild_gets",
                label: "All GETs to \(wild)",
                ruleSpec: "[GET, HEAD] \(wild)/**",
                isPassthroughOriginal: false,
                hostOverride: wild,
                portOverride: nil,
                methodsOverride: ["GET", "HEAD"],
                pathOverride: "/**"
            ))
            appendUnique(MatchGranularityOption(
                id: "wild_any",
                label: "All requests to \(wild)",
                ruleSpec: "[ANY] \(wild)/**",
                isPassthroughOriginal: false,
                hostOverride: wild,
                portOverride: nil,
                methodsOverride: nil,
                pathOverride: "/**"
            ))
        }

        return list
    }
}

@MainActor
private final class FirstMousePresetRowView: NSView {
    var labelText: String { didSet { if oldValue != labelText { needsDisplay = true } } }
    var specText: String { didSet { if oldValue != specText { needsDisplay = true } } }
    var isSelected: Bool { didSet { if oldValue != isSelected { needsDisplay = true } } }
    var onSelect: (() -> Void)?

    private var isHovered = false
    private var trackingRef: NSTrackingArea?

    init(labelText: String, specText: String, isSelected: Bool, onSelect: (() -> Void)?) {
        self.labelText = labelText
        self.specText = specText
        self.isSelected = isSelected
        self.onSelect = onSelect
        super.init(frame: .zero)
        self.wantsLayer = true
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }
    override var mouseDownCanMoveWindow: Bool { false }

    override var intrinsicContentSize: NSSize {
        NSSize(width: NSView.noIntrinsicMetric, height: 24)
    }

    override func updateTrackingAreas() {
        super.updateTrackingAreas()
        if let t = trackingRef { removeTrackingArea(t) }
        let area = NSTrackingArea(
            rect: bounds,
            options: [.mouseEnteredAndExited, .activeAlways, .inVisibleRect],
            owner: self,
            userInfo: nil
        )
        addTrackingArea(area)
        trackingRef = area
    }

    override func mouseEntered(with event: NSEvent) {
        isHovered = true
        needsDisplay = true
    }

    override func mouseExited(with event: NSEvent) {
        isHovered = false
        needsDisplay = true
    }

    override func resetCursorRects() {
        addCursorRect(bounds, cursor: .pointingHand)
    }

    override func mouseDown(with event: NSEvent) {
        if let win = self.window, !win.isKeyWindow {
            NSApp.activate(ignoringOtherApps: true)
            win.makeKeyAndOrderFront(nil)
        }
        onSelect?()
    }

    override func draw(_ dirtyRect: NSRect) {
        let rect = bounds.insetBy(dx: 0.5, dy: 0.5)
        guard rect.width > 4, rect.height > 4 else { return }

        let bg: NSColor
        let border: NSColor
        if isSelected {
            bg = NSColor(srgbRed: 0x1D / 255.0, green: 0x28 / 255.0, blue: 0x3D / 255.0, alpha: 1.0)
            border = NSColor(srgbRed: 0x4E / 255.0, green: 0x73 / 255.0, blue: 0xB5 / 255.0, alpha: 1.0)
        } else if isHovered {
            bg = NSColor(srgbRed: 0x1D / 255.0, green: 0x22 / 255.0, blue: 0x2E / 255.0, alpha: 1.0)
            border = NSColor(srgbRed: 0x33 / 255.0, green: 0x3A / 255.0, blue: 0x4A / 255.0, alpha: 1.0)
        } else {
            bg = NSColor(srgbRed: 0x16 / 255.0, green: 0x1A / 255.0, blue: 0x24 / 255.0, alpha: 1.0)
            border = NSColor(srgbRed: 0x24 / 255.0, green: 0x2A / 255.0, blue: 0x36 / 255.0, alpha: 1.0)
        }

        let path = NSBezierPath(roundedRect: rect, xRadius: 5, yRadius: 5)
        bg.setFill()
        path.fill()
        border.setStroke()
        path.lineWidth = 1.0
        path.stroke()

        // Radio indicator circle
        let radioCenterY = bounds.midY
        let outerR: CGFloat = 5.5
        let outerRect = NSRect(x: 9, y: radioCenterY - outerR, width: outerR * 2, height: outerR * 2)
        let outerCircle = NSBezierPath(ovalIn: outerRect)
        let ringColor = isSelected
            ? NSColor(srgbRed: 0x8E / 255.0, green: 0xBC / 255.0, blue: 0xFF / 255.0, alpha: 1.0)
            : NSColor(srgbRed: 0x6A / 255.0, green: 0x70 / 255.0, blue: 0x80 / 255.0, alpha: 1.0)
        ringColor.setStroke()
        outerCircle.lineWidth = 1.3
        outerCircle.stroke()

        if isSelected {
            let innerR: CGFloat = 2.8
            let innerRect = NSRect(x: 9 + outerR - innerR, y: radioCenterY - innerR, width: innerR * 2, height: innerR * 2)
            ringColor.setFill()
            NSBezierPath(ovalIn: innerRect).fill()
        }

        // Left label
        let labelAttrs: [NSAttributedString.Key: Any] = [
            .font: NSFont.systemFont(ofSize: 11, weight: isSelected ? .semibold : .medium),
            .foregroundColor: isSelected
                ? NSColor(srgbRed: 0xEA / 255.0, green: 0xF2 / 255.0, blue: 0xFF / 255.0, alpha: 1.0)
                : NSColor(srgbRed: 0xB8 / 255.0, green: 0xBA / 255.0, blue: 0xC4 / 255.0, alpha: 1.0),
        ]
        let labelSize = (labelText as NSString).size(withAttributes: labelAttrs)
        let labelX: CGFloat = 27
        (labelText as NSString).draw(
            at: NSPoint(x: labelX, y: floor((bounds.height - labelSize.height) / 2.0)),
            withAttributes: labelAttrs
        )

        // Right monospaced rule spec (adapts smoothly to both 395px inspector pane and 548px approval popup)
        let minOffset: CGFloat = bounds.width < 410 ? 128 : 172
        let specX = max(minOffset, labelX + ceil(labelSize.width) + 10)
        let maxSpecWidth = max(40, bounds.width - specX - 8)
        let pStyle = NSMutableParagraphStyle()
        pStyle.lineBreakMode = .byTruncatingMiddle
        let specAttrs: [NSAttributedString.Key: Any] = [
            .font: NSFont.monospacedSystemFont(ofSize: 10.5, weight: .regular),
            .foregroundColor: isSelected
                ? NSColor(srgbRed: 0x8D / 255.0, green: 0xD7 / 255.0, blue: 0xFD / 255.0, alpha: 1.0)
                : NSColor(srgbRed: 0x8E / 255.0, green: 0x94 / 255.0, blue: 0xA4 / 255.0, alpha: 1.0),
            .paragraphStyle: pStyle,
        ]
        let specHeight = ("Ag" as NSString).size(withAttributes: specAttrs).height
        let specRect = NSRect(
            x: specX,
            y: floor((bounds.height - specHeight) / 2.0),
            width: maxSpecWidth,
            height: ceil(specHeight) + 2
        )
        (specText as NSString).draw(in: specRect, withAttributes: specAttrs)
    }
}

@MainActor
public struct AGFirstMousePresetRow: NSViewRepresentable {
    public let option: MatchGranularityOption
    public let isSelected: Bool
    public let onSelect: () -> Void

    public func makeNSView(context: Context) -> NSView {
        FirstMousePresetRowView(
            labelText: option.label,
            specText: option.ruleSpec,
            isSelected: isSelected,
            onSelect: onSelect
        )
    }

    public func updateNSView(_ nsView: NSView, context: Context) {
        guard let row = nsView as? FirstMousePresetRowView else { return }
        row.labelText = option.label
        row.specText = option.ruleSpec
        row.isSelected = isSelected
        row.onSelect = onSelect
    }
}

// MARK: - Top-Level Keyable Approval Window (Never Replaces NSHostingView Mid-Click)

private final class KeyableApprovalWindow: NSWindow {
    var onKeyShortcut: ((String) -> Void)?

    override var canBecomeKey: Bool { true }
    override var canBecomeMain: Bool { true }

    override func keyDown(with event: NSEvent) {
        switch event.keyCode {
        case 53: // Escape -> Deny
            onKeyShortcut?("deny_once")
        case 36, 76: // Return / Keypad Enter
            if event.modifierFlags.contains(.option) {
                onKeyShortcut?("allow_once")
            } else {
                onKeyShortcut?("allow_project_or_primary")
            }
        default:
            super.keyDown(with: event)
        }
    }
}

private final class FirstMouseHostingView<Content: View>: NSHostingView<Content> {
    override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }
}

@MainActor
private final class ApprovalCardViewModel: ObservableObject {
    @Published var approval: PendingApprovalModel
    @Published var now: Date = Date()
    @Published var receivedAt: Date = Date()
    var triggerPrimaryAction: (() -> Void)?
    var triggerSessionAction: (() -> Void)?

    init(approval: PendingApprovalModel) {
        self.approval = approval
        let t = Date()
        self.now = t
        self.receivedAt = t
    }
}

private struct LiveApprovalHostView: View {
    @ObservedObject var viewModel: ApprovalCardViewModel
    let onPreset: (String) -> Void
    let onCustomRule: (CustomRulePayload) -> Void
    let onIntrinsicHeightChanged: (CGFloat) -> Void

    var body: some View {
        ApprovalContentView(
            approval: viewModel.approval,
            currentTime: viewModel.now,
            receivedAt: viewModel.receivedAt,
            onPreset: onPreset,
            onCustomRule: onCustomRule,
            onIntrinsicHeightChanged: onIntrinsicHeightChanged,
            onBindKeyboardActions: { primaryFn, sessionFn in
                viewModel.triggerPrimaryAction = primaryFn
                viewModel.triggerSessionAction = sessionFn
            }
        )
        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .strokeBorder(AGTheme.selectedPillBorder, lineWidth: 1)
        )
    }
}

@MainActor
public final class ApprovalPanelController {
    private var window: KeyableApprovalWindow?
    private var viewModel: ApprovalCardViewModel?
    private var countdownTimer: Timer?
    private var lastRequestID: String?
    private var previousApp: NSRunningApplication?
    private weak var appState: AppState?

    public init(appState: AppState) {
        self.appState = appState
    }

    public func syncVisibility() {
        guard let state = appState else { return }
        if let approval = state.pendingApproval {
            show(approval: approval, state: state)
        } else {
            dismiss()
        }
    }

    private func capturePreviousAppIfNeeded() {
        if let front = NSWorkspace.shared.frontmostApplication,
           front.processIdentifier != ProcessInfo.processInfo.processIdentifier {
            previousApp = front
        }
    }

    private func show(approval: PendingApprovalModel, state: AppState) {
        let panelWidth: CGFloat = 548
        let isNewRequest = (lastRequestID != approval.requestId)
        lastRequestID = approval.requestId

        // If window is already allocated, update ViewModel in-place WITHOUT replacing contentView!
        if let existing = window, let vm = viewModel {
            let wasVisible = existing.isVisible
            vm.approval = approval
            let now = Date()
            vm.now = now
            if isNewRequest || !wasVisible {
                vm.receivedAt = now
                capturePreviousAppIfNeeded()
                existing.contentView?.layoutSubtreeIfNeeded()
                let fittedHeight = max(210, existing.contentView?.fittingSize.height ?? 260)
                if wasVisible {
                    let oldTopLeft = NSPoint(x: existing.frame.minX, y: existing.frame.maxY)
                    existing.setContentSize(NSSize(width: panelWidth, height: fittedHeight))
                    existing.setFrameTopLeftPoint(oldTopLeft)
                } else {
                    existing.setContentSize(NSSize(width: panelWidth, height: fittedHeight))
                    positionTopRight(existing, width: panelWidth, height: fittedHeight, state: state)
                }
                activateAndOrderFront(existing)
                DispatchQueue.main.async { [weak self] in
                    self?.resizePanelSmoothly(width: panelWidth, height: 0)
                }
            }
            startCountdownTimer()
            return
        }

        capturePreviousAppIfNeeded()
        let vm = ApprovalCardViewModel(approval: approval)
        self.viewModel = vm

        let hostView = LiveApprovalHostView(
            viewModel: vm,
            onPreset: { [weak state] action in
                state?.resolvePending(action: action, customRule: nil)
            },
            onCustomRule: { [weak state] rule in
                state?.resolvePending(action: "custom_rule", customRule: rule)
            },
            onIntrinsicHeightChanged: { [weak self] newHeight in
                self?.resizePanelSmoothly(width: panelWidth, height: newHeight)
            }
        )

        let hosting = FirstMouseHostingView(rootView: hostView)
        hosting.appearance = NSAppearance(named: .darkAqua)
        hosting.frame = NSRect(x: 0, y: 0, width: panelWidth, height: 720)
        hosting.layoutSubtreeIfNeeded()
        let fittedHeight = max(210, hosting.fittingSize.height)

        let newWin = KeyableApprovalWindow(
            contentRect: NSRect(x: 0, y: 0, width: panelWidth, height: fittedHeight),
            styleMask: [.borderless],
            backing: .buffered,
            defer: false
        )
        newWin.onKeyShortcut = { [weak state, weak vm] keyAct in
            guard let state = state else { return }
            if keyAct == "allow_project_or_primary" {
                if let primaryFn = vm?.triggerPrimaryAction {
                    primaryFn()
                } else if vm?.approval.effectiveKind == "git_push" {
                    state.resolvePending(action: "allow_once", customRule: nil)
                } else {
                    state.resolvePending(action: "allow_project", customRule: nil)
                }
            } else if keyAct == "allow_once" {
                if let sessionFn = vm?.triggerSessionAction {
                    sessionFn()
                } else {
                    state.resolvePending(action: "allow_once", customRule: nil)
                }
            } else {
                state.resolvePending(action: keyAct, customRule: nil)
            }
        }
        newWin.isOpaque = false
        newWin.backgroundColor = .clear
        newWin.hasShadow = true
        newWin.level = .floating
        newWin.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        newWin.isMovableByWindowBackground = false
        newWin.hidesOnDeactivate = false
        newWin.isReleasedWhenClosed = false
        newWin.ignoresMouseEvents = false
        newWin.acceptsMouseMovedEvents = true
        newWin.appearance = NSAppearance(named: .darkAqua)
        newWin.contentView = hosting

        positionTopRight(newWin, width: panelWidth, height: fittedHeight, state: state)
        activateAndOrderFront(newWin)
        self.window = newWin
        startCountdownTimer()
    }

    private func startCountdownTimer() {
        countdownTimer?.invalidate()
        let t = Timer(timeInterval: 0.25, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.viewModel?.now = Date()
            }
        }
        RunLoop.main.add(t, forMode: .common)
        countdownTimer = t
    }

    private func positionTopRight(_ win: NSWindow, width: CGFloat, height: CGFloat, state: AppState) {
        if let screen = NSScreen.main ?? NSScreen.screens.first {
            let vf = screen.visibleFrame
            let hudOffset: CGFloat = state.activeTaps.isEmpty ? 20 : 108
            let x = vf.maxX - width - 20
            let y = vf.maxY - height - hudOffset
            win.setFrameOrigin(NSPoint(x: max(vf.minX + 16, x), y: max(vf.minY + 16, y)))
        }
    }

    private func activateAndOrderFront(_ win: NSWindow) {
        NSRunningApplication.current.activate(options: [.activateAllWindows])
        NSApp.activate()
        win.makeKeyAndOrderFront(nil)
        win.orderFrontRegardless()
    }

    private func resizePanelSmoothly(width: CGFloat, height: CGFloat) {
        guard let p = window, let cv = p.contentView else { return }
        cv.layoutSubtreeIfNeeded()
        let targetH = max(210, height > 0 ? height : cv.fittingSize.height)
        let currentTopLeft = NSPoint(x: p.frame.minX, y: p.frame.maxY)
        var nextFrame = p.frameRect(forContentRect: NSRect(x: 0, y: 0, width: width, height: targetH))
        nextFrame.origin = NSPoint(x: currentTopLeft.x, y: currentTopLeft.y - nextFrame.height)
        p.setFrame(nextFrame, display: true, animate: false)
    }

    public func dismiss() {
        countdownTimer?.invalidate()
        countdownTimer = nil
        lastRequestID = nil
        let wasVisible = window?.isVisible == true
        window?.orderOut(nil)
        if wasVisible, let prev = previousApp, !prev.isTerminated {
            previousApp = nil
            prev.activate()
        }
    }
}

// MARK: - Non-Activating Top-Right Hardware-Tap HUD Controller & View

@MainActor
public final class HardwareTapHUDController {
    private var panel: NSPanel?
    private weak var appState: AppState?

    public init(appState: AppState) {
        self.appState = appState
    }

    public func syncVisibility() {
        guard let state = appState, let tap = state.activeTaps.first else {
            dismiss()
            return
        }
        show(tap: tap)
    }

    private func show(tap: HardwareTapEventModel) {
        let width: CGFloat = 408
        let view = HardwareTapHUDView(event: tap)
        let hosting = NSHostingView(rootView: view)
        hosting.appearance = NSAppearance(named: .darkAqua)
        hosting.frame = NSRect(x: 0, y: 0, width: width, height: 140)
        hosting.layoutSubtreeIfNeeded()
        let height = max(76, hosting.fittingSize.height)

        let p: NSPanel
        if let existing = panel {
            p = existing
        } else {
            let created = NSPanel(
                contentRect: NSRect(x: 0, y: 0, width: width, height: height),
                styleMask: [.borderless, .nonactivatingPanel],
                backing: .buffered,
                defer: false
            )
            created.isOpaque = false
            created.backgroundColor = .clear
            created.hasShadow = true
            created.level = .statusBar
            created.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
            created.ignoresMouseEvents = true
            created.hidesOnDeactivate = false
            created.isReleasedWhenClosed = false
            created.appearance = NSAppearance(named: .darkAqua)
            self.panel = created
            p = created
        }

        p.contentView = hosting
        p.setContentSize(NSSize(width: width, height: height))

        if let screen = NSScreen.main ?? NSScreen.screens.first {
            let vf = screen.visibleFrame
            p.setFrameOrigin(NSPoint(x: vf.maxX - width - 20, y: vf.maxY - height - 16))
        }
        p.orderFrontRegardless()
    }

    public func dismiss() {
        panel?.orderOut(nil)
    }
}

public struct HardwareTapHUDView: View {
    public let event: HardwareTapEventModel

    public init(event: HardwareTapEventModel) {
        self.event = event
    }

    private var subtitleText: String {
        var parts: [String] = []
        if event.kind == "git-sign" {
            parts.append("SSHSIG (namespace=\"git\")")
        } else {
            parts.append("SSH Transport Auth")
        }
        if let repo = event.repoName, !repo.isEmpty {
            parts.append(repo)
        } else if let host = event.remoteHost, !host.isEmpty {
            parts.append(host)
        }
        if let key = event.keyLabel, !key.isEmpty {
            parts.append(key)
        }
        return parts.joined(separator: " • ")
    }

    public var body: some View {
        HStack(spacing: 12) {
            ZStack {
                RoundedRectangle(cornerRadius: 9, style: .continuous)
                    .fill(AGTheme.yellow.opacity(0.16))
                    .frame(width: 38, height: 38)
                Image(systemName: "key.radiowaves.forward.fill")
                    .font(.system(size: 17, weight: .semibold))
                    .foregroundStyle(AGTheme.yellow)
            }

            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(event.message)
                        .font(.system(size: 12.5, weight: .semibold))
                        .foregroundStyle(AGTheme.textPrimary)
                        .lineLimit(2)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 4)
                    HStack(spacing: 4) {
                        Circle()
                            .fill(AGTheme.yellow)
                            .frame(width: 6, height: 6)
                        Text("TAP KEY")
                            .font(.system(size: 9.5, weight: .bold, design: .monospaced))
                            .foregroundStyle(AGTheme.yellow)
                    }
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(Capsule().fill(AGTheme.yellow.opacity(0.14)))
                }

                Text(subtitleText)
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(AGTheme.textSecondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
        .frame(width: 408, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: 11, style: .continuous)
                .fill(AGTheme.inspectorBg)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 11, style: .continuous)
                .strokeBorder(AGTheme.yellow.opacity(0.48), lineWidth: 1.2)
        )
    }
}

// MARK: - Unified Approval Card (L7 HTTP + Codex/Headless request_* / MCP / SSH / git push)

public struct ApprovalContentView: View {
    public let approval: PendingApprovalModel
    public let currentTime: Date?
    public let receivedAt: Date?
    public let onPreset: (String) -> Void
    public let onCustomRule: (CustomRulePayload) -> Void
    public var onIntrinsicHeightChanged: ((CGFloat) -> Void)?
    public var onBindKeyboardActions: ((@escaping () -> Void, @escaping () -> Void) -> Void)?

    @State private var showHeaders = false
    @State private var showRuleOptions: Bool
    @State private var selectedPresetID: String = "requested"

    @State private var advScope: String = "workspace"
    @State private var advAction: String = "allow"
    @State private var advHost: String = ""
    @State private var advIncludeSubdomains: Bool = false
    @State private var advIncludePort: Bool = false
    @State private var advMethodMode: String = "current"
    @State private var advPath: String = "/**"
    @State private var advHeaderName: String = ""
    @State private var advHeaderMode: String = "present"
    @State private var advHeaderValue: String = ""

    public init(
        approval: PendingApprovalModel,
        initialExpanded: Bool = false,
        currentTime: Date? = nil,
        receivedAt: Date? = nil,
        onPreset: @escaping (String) -> Void,
        onCustomRule: @escaping (CustomRulePayload) -> Void,
        onIntrinsicHeightChanged: ((CGFloat) -> Void)? = nil,
        onBindKeyboardActions: ((@escaping () -> Void, @escaping () -> Void) -> Void)? = nil
    ) {
        self.approval = approval
        self.currentTime = currentTime
        self.receivedAt = receivedAt
        self._showRuleOptions = State(initialValue: initialExpanded)
        self.onPreset = onPreset
        self.onCustomRule = onCustomRule
        self.onIntrinsicHeightChanged = onIntrinsicHeightChanged
        self.onBindKeyboardActions = onBindKeyboardActions
    }

    private var remainingSecondsComputed: Int {
        let refNow = currentTime ?? Date()
        if let expStr = approval.expiresAt,
           let expDate = ISO8601DateFormatter.cageyFlexible(expStr) {
            return max(0, Int(ceil(expDate.timeIntervalSince(refNow))))
        }
        let base = max(0, approval.remainingSeconds ?? 25)
        if let rcv = receivedAt {
            let elapsed = max(0, Int(floor(refNow.timeIntervalSince(rcv))))
            return max(0, base - elapsed)
        }
        return base
    }

    private var processDisplayName: String {
        if let bin = approval.binary, !bin.isEmpty {
            return bin
        }
        return "\(approval.harness) agent"
    }

    private var hostStr: String {
        if let h = approval.host, !h.isEmpty {
            return h.lowercased()
        }
        if let first = approval.hosts?.first, !first.isEmpty {
            return first.lowercased()
        }
        return "unknown"
    }

    private var allRequestedHosts: [String] {
        if let hs = approval.hosts, !hs.isEmpty {
            return hs.map { $0.lowercased().trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
        }
        if hostStr != "unknown" {
            return [hostStr]
        }
        return []
    }

    private var requestedMethodsList: [String] {
        if let ms = approval.methods, !ms.isEmpty {
            return ms.map { $0.uppercased().trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
        }
        if approval.isHTTPPrompt || approval.toolName == "request_network_access" {
            return [methodStr.uppercased()]
        }
        return []
    }

    private var requestedPathPattern: String {
        let raw = (approval.path ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        if raw.isEmpty {
            return approval.isHTTPPrompt ? "/" : "/**"
        }
        if approval.isHTTPPrompt {
            // Strip query string for path matching preset display
            if let qIdx = raw.firstIndex(of: "?") {
                let prefix = String(raw[..<qIdx])
                return prefix.isEmpty ? "/" : prefix
            }
        }
        return raw
    }

    private var matchPresets: [MatchGranularityOption] {
        guard approval.hasNetworkRuleTarget, hostStr != "unknown" else { return [] }
        return MatchGranularityOption.buildPresets(
            hosts: allRequestedHosts,
            port: portVal,
            methods: requestedMethodsList,
            rawPath: approval.path ?? "",
            isHTTPPrompt: approval.isHTTPPrompt,
            isCredentialPinOnly: (approval.toolName == "request_credential_binding" && requestedMethodsList.isEmpty)
        )
    }

    private var activeSelectedPreset: MatchGranularityOption? {
        let presets = matchPresets
        if let found = presets.first(where: { $0.id == selectedPresetID }) {
            return found
        }
        return presets.first
    }

    private var portVal: Int {
        approval.port ?? 443
    }

    private var schemeStr: String {
        approval.scheme ?? "https"
    }

    private var methodStr: String {
        approval.method ?? "GET"
    }

    private var pathStr: String {
        let p = approval.path ?? "/"
        return p.isEmpty ? "/" : p
    }

    private var formattedPortSuffix: String {
        let defPort = (schemeStr == "https" || schemeStr == "wss") ? 443 : 80
        return portVal == defPort ? "" : ":\(portVal)"
    }

    private var headerPairs: [(name: String, value: String)] {
        guard let map = approval.redactedHeaders else { return [] }
        return map.keys.sorted().map { k in
            (name: k, value: (map[k] ?? []).joined(separator: ", "))
        }
    }

    private var headlineSymbol: (name: String, color: Color) {
        switch approval.effectiveKind {
        case "git_push":
            return ("arrow.up.doc.fill", AGTheme.yellow)
        case "ssh_connect":
            return ("key.radiowaves.forward.fill", AGTheme.cyan)
        case "mcp_tool":
            return ("puzzlepiece.extension.fill", AGTheme.blue)
        case "tool_request":
            if approval.toolName == "request_host_command" {
                return ("terminal.fill", AGTheme.yellow)
            }
            return (AGToolIcon.symbol(for: approval.toolName ?? "shield"), AGTheme.blue)
        default:
            return ("network.badge.shield.half.filled", AGTheme.blue)
        }
    }

    private var headlineTitle: String {
        switch approval.effectiveKind {
        case "git_push":
            return "\(approval.harness) wants to run git push to remote"
        case "ssh_connect":
            return "\(approval.harness) requests SSH tunnel to \(hostStr):\(portVal)"
        case "mcp_tool":
            return "\(approval.harness) requests 3rd-party MCP tool \(approval.toolName ?? "")"
        case "tool_request":
            if approval.toolName == "request_host_command" {
                return "\(approval.harness) requests promoted host command outside Seatbelt"
            }
            return "\(approval.harness) requests \(approval.toolName ?? "project trust grant")"
        default:
            return "\(processDisplayName) wants to connect to \(hostStr)\(formattedPortSuffix)"
        }
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            // 1. Headline
            HStack(alignment: .top, spacing: 12) {
                let sym = headlineSymbol
                ZStack {
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(AGTheme.pillBg)
                        .frame(width: 36, height: 36)
                    Image(systemName: sym.name)
                        .font(.system(size: 17, weight: .medium))
                        .foregroundStyle(sym.color)
                }

                VStack(alignment: .leading, spacing: 3) {
                    Text(headlineTitle)
                        .font(.system(size: 13.5, weight: .semibold))
                        .foregroundStyle(AGTheme.textPrimary)
                        .fixedSize(horizontal: false, vertical: true)

                    HStack(spacing: 5) {
                        AGProcessIcon(harness: approval.harness, isSelected: true)
                            .scaleEffect(0.88)
                        Text(approval.displayTitle)
                            .font(.system(size: 11.5))
                            .foregroundStyle(AGTheme.textSecondary)
                            .lineLimit(1)
                        if let ws = approval.workspacePath, !ws.isEmpty {
                            Text("•")
                                .font(.system(size: 11))
                                .foregroundStyle(AGTheme.textMuted)
                            Text(MacFormat.tildePath(ws))
                                .font(.system(size: 11.5))
                                .foregroundStyle(AGTheme.textSecondary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                        }
                    }
                }
                Spacer(minLength: 0)
            }

            // 2. Inspection Box
            if approval.isHTTPPrompt {
                httpInspectionBox
            } else {
                genericToolInspectionBox
            }

            // 3. 1-Click Match Granularity Presets (for network & credential prompts when custom Rule… editor is closed)
            if approval.hasNetworkRuleTarget && !showRuleOptions && matchPresets.count > 1 {
                matchGranularityBox
            }

            // 4. Optional Custom Rule Builder (for L7 HTTP + request_network_access + request_credential_binding)
            if approval.hasNetworkRuleTarget && showRuleOptions {
                ruleOptionsGrid
                    .padding(12)
                    .background(AGTheme.codeBg.opacity(0.85))
                    .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 6, style: .continuous)
                            .strokeBorder(AGTheme.codeBorder, lineWidth: 1)
                    )
            }

            // 5. Action Bar
            actionFooterBar
        }
        .padding(.horizontal, 18)
        .padding(.top, 18)
        .padding(.bottom, 14)
        .frame(width: 548)
        .background(AGTheme.inspectorBg)
        .onAppear {
            syncDefaultsForApproval()
            bindKeyboardCallbacks()
        }
        .onChange(of: approval.requestId) { _, _ in
            selectedPresetID = "requested"
            showRuleOptions = false
            syncDefaultsForApproval()
            bindKeyboardCallbacks()
            notifyHeightRecalc()
        }
        .onChange(of: selectedPresetID) { _, _ in
            bindKeyboardCallbacks()
        }
        .onChange(of: showRuleOptions) { _, _ in
            bindKeyboardCallbacks()
            notifyHeightRecalc()
        }
        .onChange(of: showHeaders) { _, _ in notifyHeightRecalc() }
        .onChange(of: advIncludeSubdomains) { _, includeSub in
            let parts = hostStr.split(separator: ".")
            if includeSub && parts.count >= 2 {
                advHost = "*." + parts.suffix(parts.count - 1).joined(separator: ".")
            } else if !includeSub {
                advHost = hostStr
            }
        }
    }

    private func syncDefaultsForApproval() {
        advHost = hostStr == "unknown" ? "" : hostStr
        let p = requestedPathPattern
        advPath = p.isEmpty ? "/**" : p
        if approval.workspacePath == nil || approval.workspacePath?.isEmpty == true {
            advScope = "session"
        } else {
            advScope = "workspace"
        }
    }

    private func bindKeyboardCallbacks() {
        onBindKeyboardActions?(
            { triggerApprove(scope: "workspace") },
            { triggerApprove(scope: "session") }
        )
    }

    private func triggerApprove(scope: String) {
        if approval.effectiveKind == "git_push" {
            onPreset("allow_once")
            return
        }
        if approval.hasNetworkRuleTarget {
            if showRuleOptions {
                submitCustomRule(overrideScope: scope == "session" ? "session" : nil)
                return
            }
            if let preset = activeSelectedPreset, !preset.isPassthroughOriginal {
                let scopePayload = RuleScopePayload(
                    type: scope,
                    harness: approval.harness,
                    workspace: approval.workspacePath,
                    sessionKey: scope == "session" ? approval.sessionKey : nil
                )
                let matchPayload = RuleMatchPayload(
                    host: preset.hostOverride ?? "",
                    port: preset.portOverride,
                    methods: preset.methodsOverride,
                    path: preset.pathOverride
                )
                onCustomRule(CustomRulePayload(
                    action: "allow",
                    scope: scopePayload,
                    match: matchPayload,
                    rationale: approval.rationale
                ))
                return
            }
        }
        onPreset(scope == "session" ? "allow_once" : "allow_project")
    }

    private var matchGranularityBox: some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: 6) {
                Image(systemName: "scope")
                    .font(.system(size: 10.5, weight: .semibold))
                    .foregroundStyle(AGTheme.blue)
                Text("Grant Match (click to widen or narrow)")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(AGTheme.textSecondary)
                Spacer()
            }
            .padding(.bottom, 1)

            ForEach(matchPresets) { opt in
                AGFirstMousePresetRow(
                    option: opt,
                    isSelected: (activeSelectedPreset?.id == opt.id),
                    onSelect: {
                        selectedPresetID = opt.id
                    }
                )
                .frame(height: 24)
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .background(AGTheme.codeBg.opacity(0.7))
        .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 6, style: .continuous)
                .strokeBorder(AGTheme.codeBorder, lineWidth: 1)
        )
    }

    private var genericToolInspectionBox: some View {
        VStack(alignment: .leading, spacing: 0) {
            if let tool = approval.toolName, !tool.isEmpty {
                detailSpecRow(label: "Tool") {
                    Text(tool)
                        .font(.system(size: 11.5, weight: .semibold, design: .monospaced))
                        .foregroundStyle(AGTheme.cyan)
                }
                Divider().opacity(0.5)
            }

            if let summary = approval.summary, !summary.isEmpty {
                detailSpecRow(label: "Target") {
                    Text(summary)
                        .font(.system(size: 11.5, weight: .medium, design: .monospaced))
                        .foregroundStyle(AGTheme.textPrimary)
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            if let rationale = approval.rationale, !rationale.isEmpty {
                Divider().opacity(0.5)
                detailSpecRow(label: "Rationale") {
                    Text(rationale)
                        .font(.system(size: 11.5))
                        .foregroundStyle(AGTheme.textSecondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            if let gitCtx = approval.gitContext, !gitCtx.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                Divider().opacity(0.5)
                VStack(alignment: .leading, spacing: 5) {
                    HStack(spacing: 5) {
                        Image(systemName: "point.3.filled.connected.trianglepath.dotted")
                            .font(.system(size: 10))
                            .foregroundStyle(AGTheme.yellow)
                        Text("Working Tree Context (git status / diff --stat)")
                            .font(.system(size: 10.5, weight: .semibold))
                            .foregroundStyle(AGTheme.textSecondary)
                    }
                    Text(gitCtx.trimmingCharacters(in: .whitespacesAndNewlines))
                        .font(.system(size: 10.5, design: .monospaced))
                        .foregroundStyle(AGTheme.textPrimary)
                        .lineLimit(9)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(8)
                        .background(RoundedRectangle(cornerRadius: 5).fill(AGTheme.inspectorBg))
                        .overlay(RoundedRectangle(cornerRadius: 5).strokeBorder(AGTheme.divider, lineWidth: 1))
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 8)
            }
        }
        .background(AGTheme.codeBg)
        .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 6, style: .continuous)
                .strokeBorder(AGTheme.codeBorder, lineWidth: 1)
        )
    }

    private var httpInspectionBox: some View {
        VStack(alignment: .leading, spacing: 0) {
            detailSpecRow(label: "Request") {
                Text("\(methodStr) \(pathStr)")
                    .font(.system(size: 11.5, weight: .medium, design: .monospaced))
                    .foregroundStyle(.primary)
                    .textSelection(.enabled)
                    .lineLimit(2)
                    .truncationMode(.middle)
            }

            Divider().opacity(0.5)

            detailSpecRow(label: "Protocol") {
                HStack(spacing: 6) {
                    Text("\(schemeStr.uppercased()) (Port \(portVal))")
                        .font(.system(size: 11.5))
                        .foregroundStyle(.secondary)
                    if let pid = approval.pid, pid > 0 {
                        Text("• PID \(String(pid))")
                            .font(.system(size: 11.5).monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                    Text("• \(approval.harness)")
                        .font(.system(size: 11.5))
                        .foregroundStyle(.secondary)
                }
            }

            if let argv = approval.argv, !argv.isEmpty {
                Divider().opacity(0.5)
                detailSpecRow(label: "Command") {
                    Text(MacFormat.formatArgvArray(argv))
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                        .truncationMode(.middle)
                        .textSelection(.enabled)
                }
            }

            if !headerPairs.isEmpty {
                Divider().opacity(0.5)
                VStack(alignment: .leading, spacing: 6) {
                    Button {
                        showHeaders.toggle()
                    } label: {
                        HStack(spacing: 4) {
                            Image(systemName: showHeaders ? "chevron.down" : "chevron.right")
                                .font(.system(size: 9, weight: .semibold))
                                .foregroundStyle(.secondary)
                                .frame(width: 10)
                            Text("Headers (\(headerPairs.count))")
                                .font(.system(size: 11, weight: .medium))
                                .foregroundStyle(.secondary)
                            Spacer()
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)

                    if showHeaders {
                        VStack(alignment: .leading, spacing: 3) {
                            ForEach(headerPairs, id: \.name) { pair in
                                HStack(alignment: .firstTextBaseline, spacing: 8) {
                                    Text(pair.name)
                                        .font(.system(size: 10.5, weight: .medium, design: .monospaced))
                                        .foregroundStyle(.secondary)
                                        .frame(width: 130, alignment: .trailing)
                                    Text(pair.value)
                                        .font(.system(size: 10.5, design: .monospaced))
                                        .foregroundStyle(.primary)
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                        .textSelection(.enabled)
                                }
                            }
                        }
                        .padding(.top, 2)
                    }
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
            }
        }
        .background(AGTheme.codeBg)
        .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 6, style: .continuous)
                .strokeBorder(AGTheme.codeBorder, lineWidth: 1)
        )
    }

    @ViewBuilder
    private var actionFooterBar: some View {
        HStack(spacing: 8) {
            if approval.hasNetworkRuleTarget {
                AGFirstMouseButton(showRuleOptions ? "Presets" : "Custom Rule…", role: .secondary) {
                    showRuleOptions.toggle()
                }
                .fixedSize()
            } else {
                Text(approval.effectiveKind == "git_push"
                     ? "git push always prompts per invocation."
                     : "Project grants compound in projects/<workspace-id>.yaml.")
                    .font(.system(size: 10.5))
                    .foregroundStyle(AGTheme.textMuted)
            }

            Spacer(minLength: 8)

            AGFirstMouseButton("Deny (\(String(remainingSecondsComputed))s)", role: .secondary) {
                onPreset("deny_once")
            }
            .fixedSize()

            if approval.hasNetworkRuleTarget && showRuleOptions {
                AGFirstMouseButton(advAction == "deny" ? "Block Rule" : "Save Rule", role: .primary) {
                    submitCustomRule()
                }
                .fixedSize()
            } else if approval.isHTTPPrompt {
                AGFirstMouseButton("Once", role: .secondary) {
                    onPreset("allow_once")
                }
                .fixedSize()

                AGFirstMouseButton("Allow Session", role: .secondary) {
                    triggerApprove(scope: "session")
                }
                .fixedSize()

                AGFirstMouseButton("Save to Project", role: .primary) {
                    triggerApprove(scope: "workspace")
                }
                .fixedSize()
            } else if approval.effectiveKind == "git_push" {
                AGFirstMouseButton("Approve Push", role: .primary) {
                    onPreset("allow_once")
                }
                .fixedSize()
            } else {
                let onceLabel = (approval.toolName == "request_host_command" || approval.effectiveKind == "ssh_connect")
                    ? "Allow Once"
                    : "Allow Session"
                AGFirstMouseButton(onceLabel, role: .secondary) {
                    triggerApprove(scope: "session")
                }
                .fixedSize()

                AGFirstMouseButton("Save to Project", role: .primary) {
                    triggerApprove(scope: "workspace")
                }
                .fixedSize()
            }
        }
    }

    private func notifyHeightRecalc() {
        guard let cb = onIntrinsicHeightChanged else { return }
        DispatchQueue.main.async {
            cb(0)
        }
    }

    private func detailSpecRow<Content: View>(label: String, @ViewBuilder content: () -> Content) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Text(label)
                .font(.system(size: 11, weight: .medium))
                .foregroundStyle(.secondary)
                .frame(width: 66, alignment: .trailing)
            content()
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
    }

    private var ruleOptionsGrid: some View {
        VStack(alignment: .leading, spacing: 8) {
            Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 10, verticalSpacing: 8) {
                GridRow {
                    gridLabel("Scope")
                    HStack(spacing: 8) {
                        Picker("", selection: $advScope) {
                            if let ws = approval.workspacePath, !ws.isEmpty {
                                Text("Project (\((ws as NSString).lastPathComponent))").tag("workspace")
                            }
                            Text("Current Session").tag("session")
                            Text("Harness (\(approval.harness))").tag("harness")
                            Text("Global Baseline").tag("global")
                        }
                        .labelsHidden()
                        .controlSize(.small)
                        .frame(maxWidth: 195)

                        Text("Action")
                            .font(.system(size: 11.5))
                            .foregroundStyle(.secondary)

                        Picker("", selection: $advAction) {
                            Text("Allow").tag("allow")
                            Text("Block").tag("deny")
                            Text("TLS Passthrough").tag("passthrough")
                        }
                        .labelsHidden()
                        .controlSize(.small)
                    }
                }

                GridRow {
                    gridLabel("Host")
                    VStack(alignment: .leading, spacing: 5) {
                        TextField("Exact hostname (e.g. api.example.com)", text: $advHost)
                            .textFieldStyle(.roundedBorder)
                            .controlSize(.small)
                            .font(.system(size: 11.5, design: .monospaced))

                        HStack(spacing: 14) {
                            Toggle("Include subdomains", isOn: $advIncludeSubdomains)
                                .controlSize(.small)
                                .font(.system(size: 11))
                            Toggle("Restrict to port \(portVal)", isOn: $advIncludePort)
                                .controlSize(.small)
                                .font(.system(size: 11))
                        }
                        .foregroundStyle(.secondary)
                    }
                }

                if advAction != "passthrough" {
                    GridRow {
                        gridLabel("Endpoint")
                        HStack(spacing: 6) {
                            Picker("", selection: $advMethodMode) {
                                Text("\(methodStr) only").tag("current")
                                Text("GET & HEAD").tag("get")
                                Text("Any method").tag("any")
                            }
                            .labelsHidden()
                            .controlSize(.small)
                            .frame(width: 115)

                            TextField("Path glob (e.g. /v1/**)", text: $advPath)
                                .textFieldStyle(.roundedBorder)
                                .controlSize(.small)
                                .font(.system(size: 11.5, design: .monospaced))
                        }
                    }

                    GridRow {
                        gridLabel("Header")
                        HStack(spacing: 6) {
                            TextField("Optional header name", text: $advHeaderName)
                                .textFieldStyle(.roundedBorder)
                                .controlSize(.small)
                                .font(.system(size: 11.5, design: .monospaced))

                            Picker("", selection: $advHeaderMode) {
                                Text("Present").tag("present")
                                Text("Equals").tag("exact")
                                Text("Matches").tag("regex")
                            }
                            .labelsHidden()
                            .controlSize(.small)
                            .frame(width: 86)

                            if advHeaderMode != "present" {
                                TextField("Value", text: $advHeaderValue)
                                    .textFieldStyle(.roundedBorder)
                                    .controlSize(.small)
                                    .font(.system(size: 11.5, design: .monospaced))
                            }
                        }
                    }
                }
            }

            Divider().opacity(0.4)

            Text(advScope == "session"
                 ? "Ephemeral rule active only for this session."
                 : (advScope == "workspace"
                    ? "Saved persistently to projects/<workspace-id>.yaml."
                    : "Saved persistently to global rules.yaml."))
                .font(.system(size: 10.5))
                .foregroundStyle(.tertiary)
        }
    }

    private func gridLabel(_ text: String) -> some View {
        Text(text)
            .font(.system(size: 11.5, weight: .medium))
            .foregroundStyle(.secondary)
            .frame(width: 58, alignment: .trailing)
            .gridColumnAlignment(.trailing)
    }

    private func submitCustomRule(overrideScope: String? = nil) {
        let effScope = overrideScope ?? advScope
        var methods: [String]? = nil
        if advAction != "passthrough" {
            if advMethodMode == "current" {
                let reqMs = requestedMethodsList
                methods = reqMs.isEmpty ? [methodStr] : reqMs
            } else if advMethodMode == "get" {
                methods = ["GET", "HEAD"]
            }
        }

        var headers: [String: HeaderMatcherPayload]? = nil
        let trimmedHdr = advHeaderName.trimmingCharacters(in: .whitespacesAndNewlines)
        if advAction != "passthrough" && !trimmedHdr.isEmpty {
            switch advHeaderMode {
            case "exact":
                headers = [trimmedHdr: HeaderMatcherPayload(exact: advHeaderValue)]
            case "regex":
                headers = [trimmedHdr: HeaderMatcherPayload(regex: advHeaderValue)]
            default:
                headers = [trimmedHdr: HeaderMatcherPayload(present: true)]
            }
        }

        let scope = RuleScopePayload(
            type: effScope,
            harness: effScope == "harness" ? approval.harness : nil,
            workspace: effScope == "workspace" ? approval.workspacePath : nil,
            sessionKey: effScope == "session" ? approval.sessionKey : nil
        )
        let hostTrimmed = advHost.trimmingCharacters(in: .whitespacesAndNewlines)
        let fallbackHost = hostStr == "unknown" ? "" : hostStr
        let match = RuleMatchPayload(
            host: hostTrimmed.isEmpty ? fallbackHost : hostTrimmed,
            port: advIncludePort ? portVal : nil,
            methods: methods,
            path: advAction == "passthrough" ? nil : advPath.trimmingCharacters(in: .whitespacesAndNewlines),
            headers: headers
        )
        onCustomRule(CustomRulePayload(action: advAction, scope: scope, match: match))
    }
}
