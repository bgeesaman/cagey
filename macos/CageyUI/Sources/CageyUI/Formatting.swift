import AppKit
import Foundation

public enum MacFormat {
    private static let homeDir = FileManager.default.homeDirectoryForCurrentUser.path

    public static func tildePath(_ raw: String?) -> String {
        guard let p = raw, !p.isEmpty else { return "—" }
        if p == homeDir {
            return "~"
        }
        if p.hasPrefix(homeDir + "/") {
            return "~" + String(p.dropFirst(homeDir.count))
        }
        return p
    }

    public static func parseHeaderPairs(_ rawJSON: String?) -> [(name: String, value: String)] {
        guard let s = rawJSON, !s.isEmpty,
              let data = s.data(using: .utf8),
              let dict = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else {
            return []
        }
        var pairs: [(name: String, value: String)] = []
        for key in dict.keys.sorted(by: { $0.localizedCaseInsensitiveCompare($1) == .orderedAscending }) {
            if let arr = dict[key] as? [String] {
                pairs.append((name: key, value: arr.joined(separator: ", ")))
            } else if let str = dict[key] as? String {
                pairs.append((name: key, value: str))
            }
        }
        return pairs
    }

    public static func formatArgv(_ rawJSON: String?) -> String {
        guard let s = rawJSON, !s.isEmpty,
              let data = s.data(using: .utf8),
              let arr = try? JSONSerialization.jsonObject(with: data) as? [String],
              !arr.isEmpty
        else {
            return rawJSON ?? "—"
        }
        return formatArgvArray(arr)
    }

    public static func formatArgvArray(_ arr: [String]) -> String {
        arr.map { arg in
            if arg.contains(" ") || arg.contains("\"") || arg.contains("\t") {
                let escaped = arg.replacingOccurrences(of: "\"", with: "\\\"")
                return "\"\(escaped)\""
            }
            return arg
        }.joined(separator: " ")
    }

    public static func parseStringArray(_ rawJSON: String?) -> [String] {
        guard let s = rawJSON, !s.isEmpty,
              let data = s.data(using: .utf8),
              let arr = try? JSONSerialization.jsonObject(with: data) as? [String]
        else {
            return []
        }
        return arr
    }

    public static func shortClockTime(_ iso: String, includeMillis: Bool = false) -> String {
        guard let date = ISO8601DateFormatter.cageyFlexible(iso) else {
            if let tIdx = iso.firstIndex(of: "T") {
                let after = iso[iso.index(after: tIdx)...]
                return String(after.prefix(includeMillis ? 12 : 8))
            }
            return iso
        }
        let df = DateFormatter()
        df.locale = Locale(identifier: "en_US_POSIX")
        df.dateFormat = includeMillis ? "HH:mm:ss.SSS" : "HH:mm:ss"
        return df.string(from: date)
    }

    public static func relativeOrShortTimestamp(_ iso: String) -> String {
        guard let date = ISO8601DateFormatter.cageyFlexible(iso) else {
            return shortClockTime(iso, includeMillis: false)
        }
        let df = DateFormatter()
        df.locale = Locale(identifier: "en_US_POSIX")
        df.dateFormat = "yyyy-MM-dd HH:mm:ss"
        return df.string(from: date)
    }

    public static func prettyBody(_ raw: String?) -> String? {
        guard let s = raw, !s.isEmpty else { return nil }
        let trimmed = s.trimmingCharacters(in: .whitespacesAndNewlines)
        if (trimmed.hasPrefix("{") || trimmed.hasPrefix("[")),
           let data = trimmed.data(using: .utf8),
           let obj = try? JSONSerialization.jsonObject(with: data),
           let pretty = try? JSONSerialization.data(
               withJSONObject: obj,
               options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
           ),
           let str = String(data: pretty, encoding: .utf8) {
            return str
        }
        return s
    }

    public static func humanDecision(_ decision: String, source: String) -> String {
        let cleanSrc: String
        if source.hasPrefix("project:") {
            cleanSrc = "Project Grant “\(source.dropFirst(8))”"
        } else if source.hasPrefix("rule:") {
            cleanSrc = "Rule “\(source.dropFirst(5))”"
        } else if source.hasPrefix("prompt:") {
            let p = String(source.dropFirst(7)).replacingOccurrences(of: "_", with: " ")
            cleanSrc = "Operator (\(p))"
        } else if source.hasPrefix("mode:") {
            cleanSrc = "Posture (\(source.dropFirst(5)))"
        } else if source.contains("exfiltration") {
            cleanSrc = "Exfiltration Tripwire"
        } else {
            cleanSrc = source
        }

        switch decision.lowercased() {
        case "allow":
            return "Allowed — \(cleanSrc)"
        case "passthrough":
            return "TLS Passthrough — \(cleanSrc)"
        case "deny":
            return "Blocked — \(cleanSrc)"
        default:
            return "\(decision.capitalized) — \(cleanSrc)"
        }
    }

    public static func copyToPasteboard(_ text: String) {
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(text, forType: .string)
    }
}

extension ISO8601DateFormatter {
    public static func cageyFlexible(_ raw: String) -> Date? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let f1 = ISO8601DateFormatter()
        f1.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let d = f1.date(from: trimmed) {
            return d
        }
        // Go's time.RFC3339Nano can emit >3 fractional digits (e.g. 9-digit nanoseconds),
        // which Foundation's ISO8601DateFormatter may reject; truncate fractional part to 3 digits.
        if let dotIdx = trimmed.firstIndex(of: ".") {
            let afterDot = trimmed.index(after: dotIdx)
            if let tzIdx = trimmed[afterDot...].firstIndex(where: { $0 == "Z" || $0 == "z" || $0 == "+" || $0 == "-" }) {
                let frac = trimmed[afterDot..<tzIdx]
                if frac.count > 3 {
                    let norm = String(trimmed[..<afterDot]) + String(frac.prefix(3)) + String(trimmed[tzIdx...])
                    if let d = f1.date(from: norm) {
                        return d
                    }
                }
            }
        }
        let f2 = ISO8601DateFormatter()
        f2.formatOptions = [.withInternetDateTime]
        return f2.date(from: trimmed)
    }
}
