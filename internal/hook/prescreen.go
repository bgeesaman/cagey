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
		case "sh", "bash", "zsh", "fish", "dash", "ksh", "csh", "tcsh", "eval", "env", "su", "sudo":
			return "", fmt.Sprintf("request_host_command rejects shell/privilege wrapper %q; pass the concrete target binary and arguments directly.", baseBin)
		}
		for i := 0; i < len(argv); i++ {
			a := strings.TrimSpace(argv[i])
			if (strings.HasPrefix(baseBin, "python") || baseBin == "node" || baseBin == "ruby" || baseBin == "perl") &&
				(a == "-c" || a == "-e") {
				return "", fmt.Sprintf("request_host_command rejects inline eval flag %q on %s.", a, baseBin)
			}
		}
		// Ensure argv arguments don't directly read crown jewels (including KEY=/path or --flag=KEY=/path forms)
		for _, tok := range argv[1:] {
			candidates := []string{tok}
			for _, part := range strings.Split(tok, "=") {
				if part != "" && part != tok {
					candidates = append(candidates, part)
				}
			}
			for _, cand := range candidates {
				if strings.HasPrefix(cand, "/") || strings.HasPrefix(cand, "~") {
					resolved := resolveAgainst(cand, workspacePath)
					if isCJ, cj := trust.IsCrownJewelPath(resolved, userHome, layout); isCJ {
						return "", fmt.Sprintf("request_host_command denied: argument touches protected crown-jewel path %s", cj)
					}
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

// ContainsGitPush detects `git push` or `git send-pack` anywhere across chained shell segments,
// wrapper utilities (`env`, `command`, `time`, `nohup`, `nice`, `exec`, `builtin`), shells (`-c`, `-lc`, `-ec`),
// `cagey [exec]`, quoted/escaped command names (`g'i't`, `git $'push'`, `\git`), and subshells (`$(...)`, `` `...` ``).
func ContainsGitPush(cmdLine string) bool {
	return containsGitPushDepth(cmdLine, 0)
}

const maxGitPushParseDepth = 16

func containsGitPushDepth(cmdLine string, depth int) bool {
	if strings.TrimSpace(cmdLine) == "" {
		return false
	}
	if depth > maxGitPushParseDepth {
		// Fail closed (prompt operator) on pathologically nested shell expansions.
		return true
	}

	cmds, subshells := lexShellCommands(cmdLine)
	for _, sub := range subshells {
		if containsGitPushDepth(sub, depth+1) {
			return true
		}
	}
	for _, fields := range cmds {
		if checkSimpleCommandForGitPush(fields, depth) {
			return true
		}
	}
	return false
}

func checkSimpleCommandForGitPush(fields []string, depth int) bool {
	if depth > maxGitPushParseDepth {
		return true
	}
	i := 0
	for i < len(fields) {
		tok := fields[i]
		if tok == "" {
			i++
			continue
		}
		// Skip shell compound-command keywords that can precede a simple command.
		switch tok {
		case "if", "then", "elif", "else", "while", "until", "do", "{", "}", "!", "coproc":
			i++
			continue
		}
		// Skip leading VAR=val or VAR+=val assignments.
		if isShellVarAssignment(tok) {
			i++
			continue
		}

		base := filepath.Base(tok)
		switch base {
		case "env":
			i++
			for i < len(fields) {
				f := fields[i]
				if f == "--" {
					i++
					break
				}
				if f == "-S" || f == "--split-string" {
					if i+1 < len(fields) && containsGitPushDepth(fields[i+1], depth+1) {
						return true
					}
					i += 2
					continue
				}
				if strings.HasPrefix(f, "--split-string=") {
					if containsGitPushDepth(strings.TrimPrefix(f, "--split-string="), depth+1) {
						return true
					}
					i++
					continue
				}
				if len(f) > 2 && strings.HasPrefix(f, "-S") {
					if containsGitPushDepth(f[2:], depth+1) {
						return true
					}
					i++
					continue
				}
				if f == "-u" || f == "--unset" || f == "-C" || f == "--chdir" || f == "-P" || f == "-a" || f == "--argv0" {
					i += 2
					continue
				}
				if strings.HasPrefix(f, "-") {
					i++
					continue
				}
				if strings.Contains(f, "=") {
					i++
					continue
				}
				break
			}
			continue

		case "command":
			i++
			inspectOnly := false
			for i < len(fields) {
				f := fields[i]
				if f == "--" {
					i++
					break
				}
				if !strings.HasPrefix(f, "-") || f == "-" {
					break
				}
				if !strings.HasPrefix(f, "--") && (strings.ContainsRune(f[1:], 'v') || strings.ContainsRune(f[1:], 'V')) {
					inspectOnly = true
				}
				i++
			}
			if inspectOnly {
				return false
			}
			continue

		case "nohup", "builtin":
			i++
			if i < len(fields) && fields[i] == "--" {
				i++
			}
			continue

		case "time":
			i++
			for i < len(fields) {
				f := fields[i]
				if f == "--" {
					i++
					break
				}
				if f == "-o" || f == "--output" || f == "-f" || f == "--format" {
					i += 2
					continue
				}
				if strings.HasPrefix(f, "-") && f != "-" {
					i++
					continue
				}
				break
			}
			continue

		case "nice":
			i++
			for i < len(fields) {
				f := fields[i]
				if f == "--" {
					i++
					break
				}
				if f == "-n" || f == "--adjustment" {
					i += 2
					continue
				}
				if (strings.HasPrefix(f, "-") && f != "-") || strings.HasPrefix(f, "+") {
					i++
					continue
				}
				break
			}
			continue

		case "exec":
			i++
			for i < len(fields) {
				f := fields[i]
				if f == "--" {
					i++
					break
				}
				if f == "-a" {
					i += 2
					continue
				}
				if strings.HasPrefix(f, "-") && f != "-" {
					i++
					continue
				}
				break
			}
			continue

		case "sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "csh", "tcsh", "fish":
			j := i + 1
			sawC := false
			for j < len(fields) {
				f := fields[j]
				if f == "--" {
					j++
					break
				}
				if sawC {
					break
				}
				if f == "-c" || isBundledShellCFlag(f) {
					sawC = true
					j++
					continue
				}
				if f == "-o" || f == "+o" || f == "-O" || f == "+O" || f == "--rcfile" || f == "--init-file" {
					j += 2
					continue
				}
				if (strings.HasPrefix(f, "-") && f != "-") || strings.HasPrefix(f, "+") {
					j++
					continue
				}
				break
			}
			if sawC && j < len(fields) {
				return containsGitPushDepth(fields[j], depth+1)
			}
			return false

		case "cagey":
			j := i + 1
			if j < len(fields) && fields[j] == "exec" {
				j++
			}
			for j < len(fields) {
				f := fields[j]
				if f == "--" {
					return checkSimpleCommandForGitPush(fields[j+1:], depth+1)
				}
				if f == "-c" {
					if j+1 < len(fields) && containsGitPushDepth(fields[j+1], depth+1) {
						return true
					}
					j += 2
					continue
				}
				if strings.HasPrefix(f, "-c=") {
					if containsGitPushDepth(strings.TrimPrefix(f, "-c="), depth+1) {
						return true
					}
					j++
					continue
				}
				switch f {
				case "-x", "--exec-token", "-exec-token",
					"--harness", "-harness",
					"--session", "-session",
					"--tool-call-id", "-tool-call-id",
					"--workspace", "-workspace",
					"--cwd", "-cwd":
					j += 2
					continue
				}
				if strings.HasPrefix(f, "-") {
					j++
					continue
				}
				return checkSimpleCommandForGitPush(fields[j:], depth+1)
			}
			return false

		case "git-push", "git-send-pack":
			return true

		case "git":
			j := i + 1
			for j < len(fields) {
				f := fields[j]
				if !strings.HasPrefix(f, "-") || f == "-" {
					sub := strings.ToLower(f)
					return sub == "push" || sub == "send-pack"
				}
				switch f {
				case "-C", "-c", "--git-dir", "--work-tree", "--namespace",
					"--exec-path", "--config-env", "--attr-source", "--super-prefix":
					j += 2
				default:
					j++
				}
			}
			return false

		default:
			return false
		}
	}
	return false
}

func isBundledShellCFlag(f string) bool {
	if len(f) < 2 || f[0] != '-' || f[1] == '-' {
		return false
	}
	hasC := false
	for i := 1; i < len(f); i++ {
		ch := f[i]
		if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')) {
			return false
		}
		if ch == 'c' {
			hasC = true
		}
	}
	return hasC
}

func isShellVarAssignment(tok string) bool {
	eq := strings.IndexByte(tok, '=')
	if eq <= 0 {
		return false
	}
	name := tok[:eq]
	if strings.HasSuffix(name, "+") {
		name = name[:len(name)-1]
	}
	if len(name) == 0 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if i == 0 {
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_') {
				return false
			}
		} else {
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
				return false
			}
		}
	}
	return true
}

// lexShellCommands splits a shell script into simple commands on unquoted operators
// (`;`, `|`, `||`, `|&`, `&`, `&&`, `\n`, `(`, `)`) while decoding `'...'`, `"..."`, `$'...'`,
// `$"..."`, and `\x` escapes and extracting `$(...)` and `` `...` `` command substitutions
// (both unquoted and inside double quotes) for recursive inspection.
func lexShellCommands(s string) (commands [][]string, subshells []string) {
	var curCmd []string
	var curWord strings.Builder
	inWord := false
	wordQuoted := false

	flushWord := func() {
		if inWord {
			curCmd = append(curCmd, curWord.String())
			curWord.Reset()
			inWord = false
			wordQuoted = false
		}
	}
	flushCmd := func() {
		flushWord()
		if len(curCmd) > 0 {
			commands = append(commands, curCmd)
			curCmd = nil
		}
	}

	isAllASCIIDigits := func(str string) bool {
		if len(str) == 0 {
			return false
		}
		for k := 0; k < len(str); k++ {
			if str[k] < '0' || str[k] > '9' {
				return false
			}
		}
		return true
	}

	n := len(s)
	i := 0

	var consumeQuotedSegment func(quote byte)
	consumeDoubleQuoted := func() {
		inWord = true
		wordQuoted = true
		i++ // skip opening `"`
		for i < n {
			c := s[i]
			if c == '"' {
				i++
				return
			}
			if c == '\\' {
				if i+1 < n {
					next := s[i+1]
					if next == '\n' {
						i += 2
						continue
					}
					if next == '$' || next == '`' || next == '"' || next == '\\' {
						curWord.WriteByte(next)
						i += 2
						continue
					}
				}
				curWord.WriteByte(c)
				i++
				continue
			}
			if c == '$' && i+1 < n && s[i+1] == '(' {
				sub, nextPos := extractBalancedParenSubshell(s, i+2)
				subshells = append(subshells, sub)
				curWord.WriteString("__sub__")
				i = nextPos
				continue
			}
			if c == '`' {
				sub, nextPos := extractBacktickSubshell(s, i+1, true)
				subshells = append(subshells, sub)
				curWord.WriteString("__sub__")
				i = nextPos
				continue
			}
			curWord.WriteByte(c)
			i++
		}
	}
	_ = consumeQuotedSegment

	consumeANSICQuoted := func() {
		inWord = true
		wordQuoted = true
		i += 2 // skip `$'`
		for i < n {
			c := s[i]
			if c == '\'' {
				i++
				return
			}
			if c != '\\' || i+1 >= n {
				curWord.WriteByte(c)
				i++
				continue
			}
			i++ // consume `\`
			esc := s[i]
			i++
			switch esc {
			case 'a':
				curWord.WriteByte('\a')
			case 'b':
				curWord.WriteByte('\b')
			case 'e', 'E':
				curWord.WriteByte(0x1b)
			case 'f':
				curWord.WriteByte('\f')
			case 'n':
				curWord.WriteByte('\n')
			case 'r':
				curWord.WriteByte('\r')
			case 't':
				curWord.WriteByte('\t')
			case 'v':
				curWord.WriteByte('\v')
			case '\\', '\'', '"', '?':
				curWord.WriteByte(esc)
			case 'x':
				var val byte
				digits := 0
				for digits < 2 && i < n {
					hv, ok := hexVal(s[i])
					if !ok {
						break
					}
					val = (val << 4) | hv
					i++
					digits++
				}
				if digits > 0 {
					curWord.WriteByte(val)
				} else {
					curWord.WriteString(`\x`)
				}
			case 'u', 'U':
				maxDig := 4
				if esc == 'U' {
					maxDig = 8
				}
				var r rune
				digits := 0
				for digits < maxDig && i < n {
					hv, ok := hexVal(s[i])
					if !ok {
						break
					}
					r = (r << 4) | rune(hv)
					i++
					digits++
				}
				if digits > 0 {
					curWord.WriteRune(r)
				} else {
					curWord.WriteByte(esc)
				}
			default:
				if esc >= '0' && esc <= '7' {
					val := int(esc - '0')
					digits := 1
					for digits < 3 && i < n && s[i] >= '0' && s[i] <= '7' {
						val = (val << 3) | int(s[i]-'0')
						i++
						digits++
					}
					curWord.WriteByte(byte(val))
				} else {
					curWord.WriteByte(esc)
				}
			}
		}
	}

	skipRedirectionTarget := func() {
		for i < n && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		savedCmdLen := len(curCmd)
		for i < n {
			c := s[i]
			if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ';' || c == '|' || c == '&' || c == '(' || c == ')' || c == '<' || c == '>' {
				break
			}
			if c == '\'' {
				inWord = true
				i++
				for i < n && s[i] != '\'' {
					i++
				}
				if i < n {
					i++
				}
				continue
			}
			if c == '"' {
				consumeDoubleQuoted()
				continue
			}
			if c == '$' && i+1 < n && s[i+1] == '\'' {
				consumeANSICQuoted()
				continue
			}
			if c == '$' && i+1 < n && s[i+1] == '"' {
				i++
				consumeDoubleQuoted()
				continue
			}
			if c == '$' && i+1 < n && s[i+1] == '(' {
				sub, nextPos := extractBalancedParenSubshell(s, i+2)
				subshells = append(subshells, sub)
				i = nextPos
				continue
			}
			if c == '`' {
				sub, nextPos := extractBacktickSubshell(s, i+1, false)
				subshells = append(subshells, sub)
				i = nextPos
				continue
			}
			if c == '\\' {
				if i+1 < n {
					i += 2
				} else {
					i++
				}
				continue
			}
			i++
		}
		curWord.Reset()
		inWord = false
		wordQuoted = false
		curCmd = curCmd[:savedCmdLen]
	}

	for i < n {
		c := s[i]

		// Unquoted `#` at a word boundary begins a comment through end of line.
		if c == '#' && !inWord {
			for i < n && s[i] != '\n' {
				i++
			}
			continue
		}

		switch c {
		case ' ', '\t', '\r':
			flushWord()
			i++

		case '\n', ';', '(', ')':
			flushCmd()
			i++

		case '|':
			flushCmd()
			if i+1 < n && (s[i+1] == '|' || s[i+1] == '&') {
				i += 2
			} else {
				i++
			}

		case '&':
			if i+1 < n && s[i+1] == '>' {
				// `&>` or `&>>` combined stdout+stderr redirection
				flushWord()
				i += 2
				if i < n && s[i] == '>' {
					i++
				}
				skipRedirectionTarget()
				continue
			}
			flushCmd()
			if i+1 < n && s[i+1] == '&' {
				i += 2
			} else {
				i++
			}

		case '<', '>':
			if inWord && !wordQuoted && isAllASCIIDigits(curWord.String()) {
				// Leading fd number like `2>` or `2>&1`: drop the fd prefix before skipping redirection.
				curWord.Reset()
				inWord = false
			} else {
				flushWord()
			}
			i++
			if i < n {
				if c == '>' && (s[i] == '>' || s[i] == '&' || s[i] == '|') {
					i++
				} else if c == '<' && (s[i] == '<' || s[i] == '&' || s[i] == '>') {
					i++
					if i < n && c == '<' && s[i-1] == '<' && s[i] == '<' {
						i++
					}
				}
			}
			skipRedirectionTarget()

		case '\'':
			inWord = true
			wordQuoted = true
			i++
			for i < n && s[i] != '\'' {
				curWord.WriteByte(s[i])
				i++
			}
			if i < n {
				i++
			}

		case '"':
			consumeDoubleQuoted()

		case '$':
			if i+1 < n {
				switch s[i+1] {
				case '\'':
					consumeANSICQuoted()
					continue
				case '"':
					i++
					consumeDoubleQuoted()
					continue
				case '(':
					sub, nextPos := extractBalancedParenSubshell(s, i+2)
					subshells = append(subshells, sub)
					inWord = true
					curWord.WriteString("__sub__")
					i = nextPos
					continue
				}
			}
			inWord = true
			curWord.WriteByte(c)
			i++

		case '`':
			sub, nextPos := extractBacktickSubshell(s, i+1, false)
			subshells = append(subshells, sub)
			inWord = true
			curWord.WriteString("__sub__")
			i = nextPos

		case '\\':
			if i+1 < n {
				if s[i+1] == '\n' {
					i += 2
					continue
				}
				if s[i+1] == '\r' && i+2 < n && s[i+2] == '\n' {
					i += 3
					continue
				}
				inWord = true
				wordQuoted = true
				curWord.WriteByte(s[i+1])
				i += 2
			} else {
				i++
			}

		default:
			inWord = true
			curWord.WriteByte(c)
			i++
		}
	}

	flushCmd()
	return commands, subshells
}

func extractBalancedParenSubshell(s string, start int) (inner string, nextPos int) {
	depth := 1
	i := start
	n := len(s)
	atWordBoundary := true

	for i < n {
		c := s[i]
		if c == '#' && atWordBoundary {
			for i < n && s[i] != '\n' {
				i++
			}
			atWordBoundary = true
			continue
		}
		switch c {
		case '\'':
			atWordBoundary = false
			i++
			for i < n && s[i] != '\'' {
				i++
			}
			if i < n {
				i++
			}
		case '"':
			atWordBoundary = false
			i++
			for i < n && s[i] != '"' {
				if s[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				if s[i] == '$' && i+1 < n && s[i+1] == '(' {
					_, next := extractBalancedParenSubshell(s, i+2)
					i = next
					continue
				}
				i++
			}
			if i < n {
				i++
			}
		case '$':
			if i+1 < n && s[i+1] == '\'' {
				atWordBoundary = false
				i += 2
				for i < n && s[i] != '\'' {
					if s[i] == '\\' && i+1 < n {
						i += 2
						continue
					}
					i++
				}
				if i < n {
					i++
				}
				continue
			}
			atWordBoundary = false
			i++
		case '\\':
			atWordBoundary = false
			if i+1 < n {
				i += 2
			} else {
				i++
			}
		case '(':
			depth++
			atWordBoundary = true
			i++
		case ')':
			depth--
			if depth == 0 {
				return s[start:i], i + 1
			}
			atWordBoundary = true
			i++
		case ' ', '\t', '\r', '\n', ';', '|', '&':
			atWordBoundary = true
			i++
		default:
			atWordBoundary = false
			i++
		}
	}
	return s[start:], n
}

func extractBacktickSubshell(s string, start int, inDoubleQuote bool) (inner string, nextPos int) {
	var b strings.Builder
	i := start
	n := len(s)
	for i < n {
		c := s[i]
		if c == '`' {
			return b.String(), i + 1
		}
		if c == '\\' && i+1 < n {
			next := s[i+1]
			if next == '$' || next == '`' || next == '\\' || (inDoubleQuote && next == '"') {
				b.WriteByte(next)
				i += 2
				continue
			}
			if next == '\n' {
				i += 2
				continue
			}
		}
		b.WriteByte(c)
		i++
	}
	return b.String(), n
}

func hexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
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

func extractStringWithKey(m map[string]any, defaultKey string, keys ...string) (string, string) {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok {
				return k, s
			}
		}
	}
	return defaultKey, ""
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
