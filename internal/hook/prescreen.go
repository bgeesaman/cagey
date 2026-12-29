package hook

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/bgeesaman/cagey/internal/paths"
	"github.com/bgeesaman/cagey/internal/trust"
)

var CodingRequestTools = map[string]bool{
	"request_network_access":     true,
	"request_sandbox_mount":      true,
	"request_localhost_access":   true,
	"request_credential_binding": true,
	"request_host_command":       true,
}

func normalizeMCPServerName(srv string) string {
	trimmed := strings.TrimSpace(srv)
	if strings.EqualFold(trimmed, "cagey_cagey") {
		return "cagey"
	}
	return trimmed
}

// ParseMCPToolCall identifies whether toolName (+ args) is an MCP tool invocation, returning
// (isMCP, serverName, innerToolName, innerArgs).
// Also recognizes direct `request_*` calls (e.g. from omp/pi `registerTool`).
func ParseMCPToolCall(toolName string, args map[string]any) (isMCP bool, server string, tool string, innerArgs map[string]any) {
	trimmed := strings.TrimSpace(toolName)
	lower := strings.ToLower(trimmed)

	// 1. Direct coding request_* tool (e.g. omp/pi extension or direct registration)
	if CodingRequestTools[lower] {
		return true, "cagey", lower, args
	}

	// 2. Antigravity `call_mcp_tool` wrapper
	if lower == "call_mcp_tool" {
		srv := normalizeMCPServerName(extractString(args, "ServerName", "serverName", "server"))
		tl := extractString(args, "ToolName", "toolName", "tool")
		inner, _ := args["Arguments"].(map[string]any)
		if inner == nil {
			inner, _ = args["arguments"].(map[string]any)
		}
		if inner == nil {
			inner = map[string]any{}
		}
		if srv != "" || tl != "" {
			return true, srv, tl, inner
		}
	}

	// 3. Claude / Codex / OMP double-underscore convention: `mcp__<server>__<tool>`
	if strings.HasPrefix(lower, "mcp__") {
		rest := trimmed[5:]
		if srv, tl, ok := strings.Cut(rest, "__"); ok && srv != "" && tl != "" {
			return true, normalizeMCPServerName(srv), tl, args
		}
	}

	// 4. Single-underscore or colon namespace: `mcp_<server>_<tool>` or `mcp:<server>:<tool>`
	if strings.HasPrefix(lower, "mcp:") {
		rest := trimmed[4:]
		if srv, tl, ok := strings.Cut(rest, ":"); ok && srv != "" && tl != "" {
			return true, srv, tl, args
		}
	}
	if strings.HasPrefix(lower, "cagey:") || strings.HasPrefix(lower, "cagey_") {
		sepIdx := 5
		tl := strings.ToLower(trimmed[sepIdx+1:])
		if CodingRequestTools[tl] {
			return true, "cagey", tl, args
		}
	}
	// Plugin-namespaced Antigravity MCP tools: e.g. `mcp_cagey_request_network_access`
	if strings.HasPrefix(lower, "mcp_cagey_") {
		tl := lower[len("mcp_cagey_"):]
		if CodingRequestTools[tl] {
			return true, "cagey", tl, args
		}
	}
	if strings.HasPrefix(lower, "mcp_") {
		rest := trimmed[4:]
		if srv, tl, ok := strings.Cut(rest, "_"); ok && srv != "" && tl != "" {
			return true, srv, tl, args
		}
	}

	return false, "", "", nil
}

// CanonicalRequestArgsHash computes a deterministic SHA-256 hex digest over normalized `request_*` arguments
// for two-stage `PreToolUse` -> `cagey mcp` ticket verification.
func CanonicalRequestArgsHash(toolName string, args map[string]any) string {
	normTool := strings.ToLower(strings.TrimSpace(toolName))
	if args == nil {
		args = map[string]any{}
	}
	b, _ := json.Marshal(args)
	var canonicalAny any
	_ = json.Unmarshal(b, &canonicalAny)
	canonBytes, _ := json.Marshal(map[string]any{
		"tool": normTool,
		"args": canonicalAny,
	})
	sum := sha256.Sum256(canonBytes)
	return hex.EncodeToString(sum[:])
}

// PreScreenRequestTool deterministically validates one of the 5 `request_*` tools BEFORE prompting the human.
// Returns (summaryForPrompt, autoDenyReason). When autoDenyReason != "", the request MUST be denied automatically.
func PreScreenRequestTool(
	toolName string,
	args map[string]any,
	workspacePath string,
	userHome string,
	layout *paths.Layout,
) (summary string, denyReason string) {
	lower := strings.ToLower(strings.TrimSpace(toolName))
	rationale := strings.TrimSpace(extractString(args, "rationale", "Rationale"))
	if rationale == "" {
		return "", fmt.Sprintf("%s requires a non-empty 'rationale' explaining why access is needed.", lower)
	}
	if userHome == "" {
		userHome, _ = os.UserHomeDir()
	}

	switch lower {
	case "request_network_access":
		host := strings.ToLower(strings.TrimSpace(extractString(args, "host", "Host")))
		if host == "" {
			return "", "request_network_access requires a non-empty 'host'."
		}
		if errMsg := validateNarrowHostPattern(host); errMsg != "" {
			return "", errMsg
		}
		methods := extractStringSlice(args, "methods", "Methods")
		if len(methods) == 0 {
			return "", "request_network_access requires an explicit non-empty 'methods' list (e.g. [\"GET\"])."
		}
		for _, m := range methods {
			up := strings.ToUpper(strings.TrimSpace(m))
			if up == "" || up == "*" || up == "ANY" || up == "ALL" {
				return "", "request_network_access rejects wildcard methods ('*'); list concrete HTTP methods like [\"GET\", \"POST\"]."
			}
		}
		pathGlob := strings.TrimSpace(extractString(args, "path", "Path"))
		if pathGlob == "" {
			pathGlob = "/**"
		}
		return fmt.Sprintf("Allow L7 network %v https://%s%s (%s)", methods, host, pathGlob, rationale), ""

	case "request_sandbox_mount":
		rawPath := strings.TrimSpace(extractString(args, "path", "Path"))
		mode := strings.ToLower(strings.TrimSpace(extractString(args, "mode", "Mode")))
		if rawPath == "" {
			return "", "request_sandbox_mount requires a non-empty 'path'."
		}
		switch mode {
		case "read-only", "read-write":
			target := resolveAgainst(rawPath, workspacePath)
			if isCJ, cj := trust.IsCrownJewelPath(target, userHome, layout); isCJ {
				return "", fmt.Sprintf("request_sandbox_mount denied: %s is a permanently protected crown-jewel path.", cj)
			}
			if isBroad, why := trust.IsBroadParentDirectory(target, userHome); isBroad {
				return "", fmt.Sprintf("request_sandbox_mount rejected: %s", why)
			}
			return fmt.Sprintf("Mount %s (%s) into project sandbox (%s)", target, mode, rationale), ""

		case "dotenv-direct-read", "dotenv-direct-read-write":
			target := resolveAgainst(rawPath, workspacePath)
			canonWS := paths.RealPathClean(workspacePath)
			if canonWS != "" && !isWithinDir(target, canonWS) {
				return "", fmt.Sprintf("dotenv direct access target %s must reside inside project workspace %s", target, canonWS)
			}
			return fmt.Sprintf("Grant %s on project .env file %s (%s)", mode, rawPath, rationale), ""

		default:
			return "", fmt.Sprintf("invalid mode %q (expected read-only, read-write, dotenv-direct-read, or dotenv-direct-read-write)", mode)
		}

	case "request_localhost_access":
		mode := strings.ToLower(strings.TrimSpace(extractString(args, "mode", "Mode")))
		switch mode {
		case "ephemeral-test":
			return fmt.Sprintf("Allow localhost loopback ephemeral test sockets for project (%s)", rationale), ""
		case "ports":
			ports := extractIntSlice(args, "ports", "Ports")
			if len(ports) == 0 {
				return "", "request_localhost_access with mode='ports' requires a non-empty 'ports' array."
			}
			for _, p := range ports {
				if p <= 0 || p > 65535 {
					return "", fmt.Sprintf("invalid localhost port %d", p)
				}
				if p == 9222 || p == 2375 {
					return "", fmt.Sprintf("sensitive host control port %d cannot be granted", p)
				}
			}
			return fmt.Sprintf("Allow localhost TCP ports %v for project (%s)", ports, rationale), ""
		default:
			return "", fmt.Sprintf("invalid localhost mode %q (expected 'ephemeral-test' or 'ports')", mode)
		}

	case "request_credential_binding":
		prov := strings.ToLower(strings.TrimSpace(extractString(args, "provider", "Provider")))
		prof := strings.TrimSpace(extractString(args, "profile", "Profile"))
		if prof == "" {
			prof = "default"
		}
		switch prov {
		case "gcloud", "aws", "gh", "dotenv", "command", "ssh":
		default:
			return "", fmt.Sprintf("invalid provider %q (expected gcloud, aws, gh, dotenv, command, or ssh)", prov)
		}
		hosts := extractStringSlice(args, "hosts", "Hosts")
		if len(hosts) == 0 {
			return "", "request_credential_binding requires at least one pinned destination host in 'hosts'."
		}
		for _, h := range hosts {
			if errMsg := validateNarrowHostPattern(strings.ToLower(strings.TrimSpace(h))); errMsg != "" {
				return "", errMsg
			}
		}
		methods := extractStringSlice(args, "methods", "Methods")
		if len(methods) > 0 {
			for _, m := range methods {
				up := strings.ToUpper(strings.TrimSpace(m))
				if up == "" || up == "*" || up == "ANY" || up == "ALL" {
					return "", "request_credential_binding rejects wildcard methods ('*'); list concrete HTTP methods like [\"GET\", \"POST\"]."
				}
			}
			pathGlob := strings.TrimSpace(extractString(args, "path", "Path"))
			if pathGlob == "" {
				pathGlob = "/**"
			}
			return fmt.Sprintf("Bind synthetic L7 credential %s:%s + allow %v on %v%s (%s)", prov, prof, methods, hosts, pathGlob, rationale), ""
		}
		return fmt.Sprintf("Bind synthetic L7 credential %s:%s pinned to %v (%s)", prov, prof, hosts, rationale), ""

	case "request_host_command":
		argv := extractStringSlice(args, "argv", "Argv")
		if len(argv) == 0 || strings.TrimSpace(argv[0]) == "" {
			return "", "request_host_command requires a non-empty string array 'argv'."
		}
		baseBin := strings.ToLower(filepath.Base(strings.TrimSpace(argv[0])))
		switch baseBin {
		case "sh", "bash", "zsh", "fish", "dash", "ksh", "csh", "tcsh", "eval", "su", "sudo":
			return "", fmt.Sprintf("request_host_command rejects shell/privilege wrapper %q; pass the concrete target binary and arguments directly.", baseBin)
		}
		for i := 0; i < len(argv); i++ {
			a := strings.TrimSpace(argv[i])
			if (strings.HasPrefix(baseBin, "python") || baseBin == "node" || baseBin == "ruby" || baseBin == "perl") &&
				(a == "-c" || a == "-e") {
				return "", fmt.Sprintf("request_host_command rejects inline eval flag %q on %s.", a, baseBin)
			}
		}
		// Ensure argv arguments don't directly read crown jewels
		for _, tok := range argv[1:] {
			if strings.HasPrefix(tok, "/") || strings.HasPrefix(tok, "~") {
				resolved := resolveAgainst(tok, workspacePath)
				if isCJ, cj := trust.IsCrownJewelPath(resolved, userHome, layout); isCJ {
					return "", fmt.Sprintf("request_host_command denied: argument touches protected crown-jewel path %s", cj)
				}
			}
		}
		return fmt.Sprintf("Run host command (once, outside Seatbelt): %s (%s)", strings.Join(argv, " "), rationale), ""
	}

	return "", fmt.Sprintf("unknown request tool %q", toolName)
}

func validateNarrowHostPattern(host string) string {
	if host == "*" {
		return "wildcard host '*' is rejected; specify an exact hostname (e.g. 'api.github.com') or single service domain wildcard (e.g. '*.googleapis.com')."
	}
	if strings.Contains(host, "*") {
		if !strings.HasPrefix(host, "*.") || strings.Contains(host[2:], "*") {
			return fmt.Sprintf("invalid wildcard host %q; only '*.domain.tld' suffix wildcards are permitted.", host)
		}
		domainPart := host[2:]
		labels := strings.Split(domainPart, ".")
		if len(labels) < 2 || len(labels[0]) == 0 || len(labels[1]) == 0 {
			return fmt.Sprintf("broad TLD wildcard %q is rejected; specify at least a concrete domain such as '*.googleapis.com'.", host)
		}
		// Reject public multi-tenant 2-label suffix wildcards like *.co.uk if empty 3rd label
		if len(labels) == 2 && len(labels[0]) <= 2 && len(labels[1]) <= 2 {
			return fmt.Sprintf("broad country-TLD wildcard %q is rejected.", host)
		}
	}
	return ""
}

// ContainsGitPush detects `git push` or `git send-pack` anywhere across chained shell segments or subshells.
func ContainsGitPush(cmdLine string) bool {
	if !strings.Contains(cmdLine, "git") {
		return false
	}
	// Replace common command separators and subshell delimiters with newlines so each simple command can be scanned
	norm := strings.NewReplacer(
		"&&", "\n",
		"||", "\n",
		";", "\n",
		"|", "\n",
		"$(", "\n",
		"`", "\n",
		"(", "\n",
		")", "\n",
	).Replace(cmdLine)

	for _, seg := range strings.Split(norm, "\n") {
		fields := tokenizeShellSimple(seg)
		for i := 0; i < len(fields); i++ {
			tok := fields[i]
			// Skip leading VAR=val assignments or env/command wrappers
			if strings.Contains(tok, "=") && !strings.HasPrefix(tok, "-") {
				continue
			}
			base := filepath.Base(tok)
			if base == "env" || base == "command" || base == "time" {
				continue
			}
			if base == "sh" || base == "bash" || base == "zsh" {
				// Recursively inspect `-c <subcmd>`
				for j := i + 1; j < len(fields); j++ {
					if fields[j] == "-c" && j+1 < len(fields) {
						if ContainsGitPush(fields[j+1]) {
							return true
						}
					}
				}
				break
			}
			if base != "git" {
				break
			}
			// Found `git`! Advance past global git options (-C <dir>, -c <k=v>, --git-dir=..., --work-tree=..., -p, etc.)
			j := i + 1
			for j < len(fields) {
				f := fields[j]
				if !strings.HasPrefix(f, "-") {
					sub := strings.ToLower(f)
					if sub == "push" || sub == "send-pack" {
						return true
					}
					break
				}
				switch f {
				case "-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--config-env":
					j += 2
				default:
					j++
				}
			}
			break
		}
	}
	return false
}

func tokenizeShellSimple(s string) []string {
	var out []string
	var cur strings.Builder
	inSingle := false
	inDouble := false

	flush := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}

	for i := 0; i < len(s); i++ {
		c := s[i]
		if inDouble {
			if c == '\\' && i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
				continue
			}
			if c == '"' {
				inDouble = false
				continue
			}
			cur.WriteByte(c)
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
				continue
			}
			cur.WriteByte(c)
			continue
		}
		switch c {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '\\':
			if i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
			}
		case ' ', '\t', '\r':
			flush()
		default:
			cur.WriteByte(c)
		}
	}
	flush()
	return out
}

// ExtractPatchTargetPaths extracts all target file paths from Codex `apply_patch` payloads
// (`*** Add File: ...`, `*** Update File: ...`, `*** Delete File: ...`, `*** Move to: ...`)
// and standard Unified Diff headers (`--- a/...`, `+++ b/...`).
func ExtractPatchTargetPaths(patchText string) []string {
	var out []string
	for _, rawLine := range strings.Split(patchText, "\n") {
		line := strings.TrimSpace(rawLine)
		for _, prefix := range []string{
			"*** Add File:",
			"*** Update File:",
			"*** Delete File:",
			"*** Move to:",
		} {
			if strings.HasPrefix(line, prefix) {
				p := strings.TrimSpace(strings.TrimPrefix(line, prefix))
				if p != "" {
					out = append(out, p)
				}
			}
		}
		if strings.HasPrefix(line, "+++ ") || strings.HasPrefix(line, "--- ") {
			p := strings.TrimSpace(line[4:])
			if idx := strings.IndexByte(p, '\t'); idx >= 0 {
				p = p[:idx]
			}
			if p == "/dev/null" || p == "" {
				continue
			}
			if strings.HasPrefix(p, "a/") || strings.HasPrefix(p, "b/") {
				p = p[2:]
			}
			if p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}

func resolveAgainst(p, baseDir string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if p == "~" || strings.HasPrefix(p, "~/") {
		return paths.RealPathClean(p)
	}
	if !filepath.IsAbs(p) && baseDir != "" {
		p = filepath.Join(baseDir, p)
	}
	return paths.RealPathClean(p)
}

func isWithinDir(target, dir string) bool {
	if target == "" || dir == "" {
		return false
	}
	return target == dir || strings.HasPrefix(target, dir+string(filepath.Separator))
}

func extractString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok {
				return s
			}
		}
	}
	return ""
}

func extractStringSlice(m map[string]any, keys ...string) []string {
	for _, k := range keys {
		v, ok := m[k]
		if !ok {
			continue
		}
		switch val := v.(type) {
		case []string:
			return val
		case []any:
			out := make([]string, 0, len(val))
			for _, item := range val {
				if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
					out = append(out, strings.TrimSpace(s))
				}
			}
			return out
		case string:
			if strings.TrimSpace(val) != "" {
				return []string{strings.TrimSpace(val)}
			}
		}
	}
	return nil
}

func extractIntSlice(m map[string]any, keys ...string) []int {
	for _, k := range keys {
		v, ok := m[k]
		if !ok {
			continue
		}
		switch val := v.(type) {
		case []int:
			return val
		case []any:
			out := make([]int, 0, len(val))
			for _, item := range val {
				switch n := item.(type) {
				case float64:
					out = append(out, int(n))
				case int:
					out = append(out, n)
				}
			}
			return out
		}
	}
	return nil
}
