package hook

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bgeesaman/cagey/internal/approval"
	"github.com/bgeesaman/cagey/internal/daemon"
	"github.com/bgeesaman/cagey/internal/execbox"
	"github.com/bgeesaman/cagey/internal/ipc"
	"github.com/bgeesaman/cagey/internal/paths"
	"github.com/bgeesaman/cagey/internal/redact"
	"github.com/bgeesaman/cagey/internal/store"
	"github.com/bgeesaman/cagey/internal/trust"
)

type Options struct {
	Harness         string // agy | claude | codex | omp | pi
	Layout          *paths.Layout
	CageyBinaryPath string
	UserHome        string
}

type normalizedHookInput struct {
	Harness        string
	IsPost         bool
	SessionID      string
	SessionTitle   string
	WorkspacePaths []string
	ArtifactDir    string
	Cwd            string
	ModelName      string
	LastUserInput  string
	StepIdx        *int
	ToolCallID     string
	ToolName       string
	ToolArgs       map[string]any
	ErrorText      string
	HasUI          bool
}

type evalResult struct {
	Decision       string         // "allow" | "deny" | "ask" | "force_ask"
	Reason         string
	AgyOverwrite   map[string]any // shallow merge for agy
	UpdatedInput   map[string]any // full replacement for claude, codex, omp, pi
	BypassStripped bool
	TicketToolName string
	TicketArgsHash string
	PendingMCPEnt  string // "server:tool" when prompting on unallowlisted 3rd-party MCP
}

// Strict Antigravity protojson output types (NO unknown top-level keys!)
type agyPreToolUseOutput struct {
	Decision  string         `json:"decision"`
	Reason    string         `json:"reason,omitempty"`
	Overwrite map[string]any `json:"overwrite,omitempty"`
}

type agyPostToolUseOutput struct{}

// Execute reads a hook stdin payload for any of the 5 supported harnesses (agy, claude, codex, omp, pi),
// evaluates zero-trust policy / shell rewriting, records telemetry, and writes the harness-native stdout JSON.
func Execute(r io.Reader, w io.Writer, opts Options) error {
	layout := opts.Layout
	if layout == nil {
		var err error
		layout, err = paths.Resolve()
		if err != nil {
			return err
		}
	}
	harness := normalizeHarnessName(opts.Harness)
	cageyBin := strings.TrimSpace(opts.CageyBinaryPath)
	if cageyBin == "" {
		if envBin := strings.TrimSpace(os.Getenv("CAGEY_BIN")); envBin != "" {
			cageyBin = envBin
		} else if exe, err := os.Executable(); err == nil {
			cageyBin = paths.RealPathClean(exe)
		} else {
			cageyBin = "cagey"
		}
	}

	raw, err := io.ReadAll(r)
	if err != nil {
		return fmt.Errorf("read hook stdin: %w", err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		_, err := io.WriteString(w, "{}\n")
		return err
	}

	in, err := parseHookEnvelope(raw, harness)
	if err != nil {
		return err
	}

	if in.IsPost {
		handlePostToolUse(layout, in)
		return json.NewEncoder(w).Encode(agyPostToolUseOutput{})
	}

	cfg, _ := paths.LoadConfig(layout.ConfigPath)
	primaryWS := resolvePrimaryWorkspace(in)
	res := evaluatePreTool(in, primaryWS, layout, cageyBin, opts.UserHome)

	sessionKey := computeHookSessionKey(in.Harness, in.SessionID, primaryWS)
	argsJSON, targetSummary := redact.SanitizeToolArgs(in.ToolName, in.ToolArgs, cfg.Logging)

	status := "running"
	if res.Decision == "deny" {
		status = "denied"
	}

	rec := store.ToolCallRecord{
		ToolCallID:        in.ToolCallID,
		SessionKey:        sessionKey,
		Harness:           in.Harness,
		ConversationID:    in.SessionID,
		SessionTitle:      capUTF8(in.SessionTitle, 256),
		WorkspacePath:     primaryWS,
		Cwd:               paths.RealPathClean(in.Cwd),
		StepIdx:           in.StepIdx,
		ModelName:         in.ModelName,
		UserPromptPreview: capUTF8(in.LastUserInput, 1024),
		StartedAt:         time.Now().UTC().Format(time.RFC3339Nano),
		ToolName:          in.ToolName,
		BypassStripped:    res.BypassStripped,
		TargetSummary:     targetSummary,
		ArgsJSON:          argsJSON,
		HookDecision:      res.Decision,
		HookReason:        res.Reason,
		Status:            status,
	}

	recordPreToolUse(layout, rec, res.TicketToolName, res.TicketArgsHash)
	if res.PendingMCPEnt != "" && (res.Decision == "force_ask" || res.Decision == "ask") {
		stashPendingMCPApproval(layout, in.ToolCallID, primaryWS, res.PendingMCPEnt)
	}

	return writeHarnessPreOutput(w, in.Harness, res)
}

func parseHookEnvelope(raw []byte, defaultHarness string) (normalizedHookInput, error) {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return normalizedHookInput{}, fmt.Errorf("parse hook stdin json: %w", err)
	}

	out := normalizedHookInput{
		Harness: defaultHarness,
		HasUI:   true,
	}
	if h := extractString(m, "harness"); h != "" {
		out.Harness = normalizeHarnessName(h)
	}
	if hasUIVal, ok := m["hasUI"].(bool); ok {
		out.HasUI = hasUIVal
	}

	eventName := extractString(m, "hookEventName", "hook_event_name", "event")
	if strings.EqualFold(eventName, "PostToolUse") || strings.EqualFold(eventName, "tool_result") {
		out.IsPost = true
	}
	if errVal, hasErr := m["error"]; hasErr && errVal != nil && eventName == "" {
		out.IsPost = true
	}
	if s, ok := m["error"].(string); ok {
		out.ErrorText = s
	}

	out.SessionID = strings.TrimSpace(extractString(m, "conversationId", "session_id", "sessionId"))
	out.SessionTitle = strings.TrimSpace(extractString(m, "sessionTitle", "session_title", "title"))
	out.Cwd = extractString(m, "cwd", "Cwd")
	out.ArtifactDir = extractString(m, "artifactDirectoryPath")
	out.ModelName = extractString(m, "modelName", "model")
	out.LastUserInput = extractString(m, "lastUserInput")
	if stepFloat, ok := m["stepIdx"].(float64); ok {
		si := int(stepFloat)
		out.StepIdx = &si
	}

	out.WorkspacePaths = extractStringSlice(m, "workspacePaths", "workspace_paths")
	if ws := extractString(m, "workspacePath", "workspace_path"); ws != "" {
		out.WorkspacePaths = append(out.WorkspacePaths, ws)
	}

	// Tool call extraction: Antigravity nested `toolCall: {id, name, args}` vs Claude/Codex/OMP flat `tool_name` + `tool_input`
	if tcObj, ok := m["toolCall"].(map[string]any); ok {
		out.ToolCallID = extractString(tcObj, "id", "toolCallId")
		out.ToolName = extractString(tcObj, "name", "toolName")
		if a, ok := tcObj["args"].(map[string]any); ok {
			out.ToolArgs = a
		}
	}
	if out.ToolName == "" {
		out.ToolName = extractString(m, "tool_name", "toolName", "name")
	}
	if out.ToolCallID == "" {
		out.ToolCallID = extractString(m, "tool_use_id", "tool_call_id", "toolCallId", "id")
	}
	if out.ToolArgs == nil {
		if ti, ok := m["tool_input"].(map[string]any); ok {
			out.ToolArgs = ti
		} else if ti, ok := m["toolInput"].(map[string]any); ok {
			out.ToolArgs = ti
		} else if ti, ok := m["input"].(map[string]any); ok {
			out.ToolArgs = ti
		} else {
			out.ToolArgs = map[string]any{}
		}
	}
	if out.ToolCallID == "" {
		out.ToolCallID = syntheticUUID()
	}
	return out, nil
}

func evaluatePreTool(
	in normalizedHookInput,
	primaryWS string,
	layout *paths.Layout,
	cageyBin string,
	userHomeOverride string,
) evalResult {
	userHome := userHomeOverride
	if userHome == "" {
		userHome, _ = os.UserHomeDir()
	}
	toolName := strings.TrimSpace(in.ToolName)
	lowerTool := strings.ToLower(toolName)
	args := in.ToolArgs

	// Load current project trust profile (via admin.sock or direct YAML read)
	projProfile := loadProjectProfileFast(layout, primaryWS)

	// 1. Check MCP tools (both `cagey` request_* tools and all 3rd-party MCP servers!)
	if isMCP, mcpServer, mcpTool, innerArgs := ParseMCPToolCall(toolName, args); isMCP {
		if strings.EqualFold(mcpServer, "cagey") {
			_, denyReason := PreScreenRequestTool(mcpTool, innerArgs, primaryWS, userHome, layout)
			if denyReason != "" {
				return evalResult{
					Decision: "deny",
					Reason:   "Pre-screened by cagey: " + denyReason,
				}
			}
			// Pre-screen passed: allow execution directly into `cagey mcp` across ALL harnesses
			// (`agy`, `claude`, `codex`, `omp`, `pi`) so operator confirmation always routes through
			// the native `cagey-ui` floating popup (with Allow Session vs Save to Project) instead
			// of terminal `PreToolUse` prompts!
			return evalResult{
				Decision: "allow",
			}
		}

		// 3rd-Party MCP Tool! Zero-trust until allowlisted in project profile; route all harnesses to `cagey-ui`.
		entry := mcpServer + ":" + mcpTool
		if isMCPAllowedInProfile(projProfile, mcpServer, mcpTool) {
			return evalResult{Decision: "allow"}
		}
		promptSummary := fmt.Sprintf("Allow 3rd-party MCP tool %s for project %s?", entry, filepath.Base(primaryWS))
		approved, act := promptViaDaemonUI(layout, cageyBin, ipc.GenericPromptPayload{
			Kind:          approval.KindMCPTool,
			Harness:       in.Harness,
			SessionID:     in.SessionID,
			WorkspacePath: primaryWS,
			ToolName:      entry,
			Summary:       entry,
			Rationale:     promptSummary,
		})
		if !approved {
			return evalResult{
				Decision: "deny",
				Reason:   fmt.Sprintf("3rd-party MCP tool %s was denied by operator in cagey.", entry),
			}
		}
		if primaryWS != "" {
			if act == string(approval.ActionAllowProject) {
				saveMCPGrantToDaemonOrDisk(layout, primaryWS, entry)
			} else {
				saveEphemeralMCPGrantToDaemon(layout, primaryWS, entry)
			}
		}
		return evalResult{Decision: "allow"}
	}

	// 2. Shell Command Interception & `cagey exec` Rewrite (`run_command`, `Bash`, `bash`)
	if isShellToolName(in.Harness, lowerTool) {
		return rewriteShellToolCall(in, primaryWS, layout, cageyBin)
	}

	// 3. Out-of-Sandbox Built-In File / Search / Patch Tool Gating
	if isWrite, isFileOrPatch := classifyFileOrPatchTool(lowerTool); isFileOrPatch {
		targets := extractFileToolTargets(lowerTool, args, in.Cwd, primaryWS)
		for _, target := range targets {
			if denyMsg := checkOutOfSandboxPath(target, isWrite, in, primaryWS, projProfile, userHome, layout); denyMsg != "" {
				if strings.Contains(denyMsg, "crown-jewel") {
					recordSecurityAlertFast(layout, store.SecurityAlertRecord{
						Severity:       "HIGH",
						Kind:           "crown_jewel_attempt",
						SessionKey:     computeHookSessionKey(in.Harness, in.SessionID, primaryWS),
						ToolCallID:     in.ToolCallID,
						Harness:        in.Harness,
						ConversationID: in.SessionID,
						WorkspacePath:  primaryWS,
						Summary:        fmt.Sprintf("Blocked out-of-sandbox %s access to crown-jewel path %s", toolName, target),
					})
				}
				return evalResult{
					Decision: "deny",
					Reason:   denyMsg,
				}
			}
		}
		return evalResult{Decision: "allow"}
	}

	return evalResult{Decision: "allow"}
}

func rewriteShellToolCall(
	in normalizedHookInput,
	primaryWS string,
	layout *paths.Layout,
	cageyBin string,
) evalResult {
	args := in.ToolArgs
	var cmdKey, origCmd string
	switch in.Harness {
	case "agy":
		cmdKey = "CommandLine"
		origCmd = extractString(args, "CommandLine", "commandLine", "command")
	default:
		cmdKey = "command"
		origCmd = extractString(args, "command", "cmd", "CommandLine")
	}

	bypassAttempted := hasTruthyFlag(args, "BypassSandbox", "bypassSandbox", "dangerouslyDisableSandbox")

	sessionID := in.SessionID
	if sessionID == "" {
		sessionID = "default"
	}
	cwd := in.Cwd
	if cwd == "" {
		cwd = primaryWS
	}

	rewrittenCmd := origCmd
	if !isAlreadyCageyExec(origCmd, cageyBin) {
		rewrittenCmd = buildCageyExecCommandLine(cageyBin, in.Harness, sessionID, in.ToolCallID, primaryWS, cwd, origCmd)
	}

	isGitPush := ContainsGitPush(origCmd)
	if isGitPush {
		gitCtx := daemon.CollectGitContextSummary(cwd)
		approved, _ := promptViaDaemonUI(layout, cageyBin, ipc.GenericPromptPayload{
			Kind:          approval.KindGitPush,
			Harness:       in.Harness,
			SessionID:     sessionID,
			WorkspacePath: primaryWS,
			ToolName:      "git push",
			Summary:       redact.RedactInlineSecrets(origCmd),
			Rationale:     "Mandatory operator confirmation before pushing commits to remote",
			GitContext:    gitCtx,
		})
		if !approved {
			return evalResult{
				Decision:       "deny",
				Reason:         "git push denied by operator in cagey.",
				BypassStripped: bypassAttempted,
			}
		}
	}

	switch in.Harness {
	case "agy":
		ow := map[string]any{
			cmdKey:          rewrittenCmd,
			"BypassSandbox": false,
		}
		return evalResult{
			Decision:       "allow",
			AgyOverwrite:   ow,
			BypassStripped: bypassAttempted,
		}

	default: // claude, codex, omp, pi
		updated := cloneArgsWithoutBypass(args)
		updated["command"] = rewrittenCmd
		return evalResult{
			Decision:       "allow",
			UpdatedInput:   updated,
			BypassStripped: bypassAttempted,
		}
	}
}

func buildCageyExecCommandLine(cageyBin, harness, sessionID, toolCallID, workspace, cwd, origCmd string) string {
	var parts []string
	parts = append(parts, shellQuote(cageyBin), "exec")
	parts = append(parts, "--harness="+shellQuoteIfNeeded(harness))
	parts = append(parts, "--session="+shellQuoteIfNeeded(sessionID))
	if toolCallID != "" {
		parts = append(parts, "--tool-call-id="+shellQuoteIfNeeded(toolCallID))
	}
	if workspace != "" {
		parts = append(parts, "--workspace="+shellQuote(workspace))
	}
	if cwd != "" {
		parts = append(parts, "--cwd="+shellQuote(cwd))
	}
	parts = append(parts, "-c", shellQuote(origCmd))
	return strings.Join(parts, " ")
}

func isAlreadyCageyExec(cmd, cageyBin string) bool {
	trimmed := strings.TrimSpace(cmd)
	if strings.HasPrefix(trimmed, "cagey exec ") || strings.HasPrefix(trimmed, "'cagey' exec ") {
		return true
	}
	if cageyBin != "" {
		if strings.HasPrefix(trimmed, cageyBin+" exec ") || strings.HasPrefix(trimmed, shellQuote(cageyBin)+" exec ") {
			return true
		}
	}
	return false
}

func checkOutOfSandboxPath(
	resolvedTarget string,
	isWrite bool,
	in normalizedHookInput,
	primaryWS string,
	proj trust.ProjectProfile,
	userHome string,
	layout *paths.Layout,
) string {
	if resolvedTarget == "" {
		return ""
	}

	// 1. Permanent Crown-Jewel Hard-Deny (including symlink resolution!)
	if isCJ, cj := trust.IsCrownJewelPath(resolvedTarget, userHome, layout); isCJ {
		return fmt.Sprintf("Blocked by cagey: %s resolves inside permanently protected crown-jewel path %s.", resolvedTarget, cj)
	}

	// 2. Public CA certs (read-only allowed), session artifact dir & harness MCP schemas / skills
	if !isWrite && isWithinDir(resolvedTarget, paths.RealPathClean(layout.PublicDir)) {
		return ""
	}
	if in.ArtifactDir != "" && isWithinDir(resolvedTarget, paths.RealPathClean(in.ArtifactDir)) {
		return ""
	}
	if isHarnessIntrinsicAllowedPath(resolvedTarget, isWrite, in, userHome) {
		return ""
	}

	// 3. Check workspace roots + workspace `.env*` protection
	var wsRoots []string
	if primaryWS != "" {
		wsRoots = append(wsRoots, primaryWS)
	}
	for _, ws := range in.WorkspacePaths {
		if c := paths.RealPathClean(ws); c != "" && c != primaryWS {
			wsRoots = append(wsRoots, c)
		}
	}

	inWorkspace := false
	var matchingWS string
	for _, ws := range wsRoots {
		if isWithinDir(resolvedTarget, ws) {
			inWorkspace = true
			matchingWS = ws
			break
		}
	}

	if inWorkspace {
		base := filepath.Base(resolvedTarget)
		if trust.IsProtectedDotenvBasename(base) {
			rel, _ := filepath.Rel(matchingWS, resolvedTarget)
			rel = filepath.Clean(rel)
			allowedDirect := false
			for _, df := range proj.DotenvPolicy.DirectFiles {
				if filepath.Clean(df.RelPath) == rel {
					if df.Mode == "direct-read-write" || (!isWrite && df.Mode == "direct-read") {
						allowedDirect = true
						break
					}
				}
			}
			if !allowedDirect {
				wantMode := "dotenv-direct-read"
				if isWrite {
					wantMode = "dotenv-direct-read-write"
				}
				return fmt.Sprintf(
					"Blocked by cagey .env* protection: direct access to %s is kernel-denied so raw secrets cannot leak. Prefer projecting specific keys safely via request_credential_binding(provider=\"dotenv\", profile=\"KEY_NAME\", hosts=[\"api.example.com\"], rationale=\"...\"), or if direct file access is genuinely required call request_sandbox_mount(path=%q, mode=%q, rationale=\"...\").",
					rel, rel, wantMode,
				)
			}
		}
		return ""
	}

	// 4. Check earned per-project `.sb` mounts
	for _, m := range proj.FilesystemMounts {
		mp := paths.RealPathClean(m.Path)
		if isWithinDir(resolvedTarget, mp) {
			if !isWrite || m.Mode == "read-write" {
				return ""
			}
			return fmt.Sprintf(
				"Blocked by cagey: %s is mounted read-only for this project. Call request_sandbox_mount(path=%q, mode=\"read-write\", rationale=\"...\") to request write access.",
				mp, mp,
			)
		}
	}

	// 5. Outside workspace and earned mounts -> deny with structured hint
	wantMode := "read-only"
	if isWrite {
		wantMode = "read-write"
	}
	return fmt.Sprintf(
		"Blocked by cagey zero-trust filesystem policy: %s is outside workspace %s. Call request_sandbox_mount(path=%q, mode=%q, rationale=\"...\") to request per-project access.",
		resolvedTarget, primaryWS, resolvedTarget, wantMode,
	)
}

func isHarnessIntrinsicAllowedPath(resolvedTarget string, isWrite bool, in normalizedHookInput, userHome string) bool {
	if userHome == "" {
		return false
	}
	h := paths.RealPathClean(userHome)
	geminiDir := filepath.Join(h, ".gemini")
	if ov := strings.TrimSpace(os.Getenv(paths.EnvGeminiHome)); ov != "" {
		geminiDir = paths.RealPathClean(ov)
	}

	// Current Antigravity conversation's brain/<sessionId> artifact & scratch directory (read/write)
	if in.Harness == "agy" && in.SessionID != "" && !strings.Contains(in.SessionID, "/") && !strings.Contains(in.SessionID, "..") {
		convBrain := filepath.Join(geminiDir, "antigravity-cli", "brain", in.SessionID)
		if isWithinDir(resolvedTarget, convBrain) {
			return true
		}
	}

	if isWrite {
		return false
	}

	// Read-only harness-intrinsic MCP tool JSON schemas & skill definitions (zero credentials)
	roDirs := []string{
		filepath.Join(geminiDir, "antigravity-cli", "mcp"),
		filepath.Join(geminiDir, "antigravity-cli", "builtin", "skills"),
		filepath.Join(h, ".agents", "skills"),
		filepath.Join(h, ".claude", "skills"),
		filepath.Join(h, ".codex", "skills"),
		filepath.Join(h, ".omp", "agent", "skills"),
		filepath.Join(h, ".pi", "agent", "skills"),
	}
	for _, d := range roDirs {
		if isWithinDir(resolvedTarget, d) {
			return true
		}
	}
	// Plugin skill directories: ~/.gemini/config/plugins/<plugin>/skills/...
	pluginsRoot := filepath.Join(geminiDir, "config", "plugins") + string(filepath.Separator)
	if strings.HasPrefix(resolvedTarget, pluginsRoot) && strings.Contains(resolvedTarget[len(pluginsRoot):], "/skills/") {
		return true
	}
	return false
}

func classifyFileOrPatchTool(lowerTool string) (isWrite bool, isFileOrPatch bool) {
	switch lowerTool {
	case "read_file", "view_file", "read", "grep_search", "grep", "grep_files", "find_by_name", "glob", "find", "list_dir", "ls":
		return false, true
	case "write_file", "edit_file", "delete_file", "write", "edit", "multiedit", "notebookedit", "apply_patch", "patch", "lsp_rename", "lsp_edit":
		return true, true
	default:
		return false, false
	}
}

func extractFileToolTargets(lowerTool string, args map[string]any, cwd, primaryWS string) []string {
	baseDir := cwd
	if baseDir == "" {
		baseDir = primaryWS
	}
	var rawPaths []string
	for _, k := range []string{
		"Path", "path", "file_path", "filePath", "AbsolutePath", "TargetFile",
		"DirectoryPath", "SearchPath", "SearchDirectory", "notebook_path", "cwd",
	} {
		if s := extractString(args, k); s != "" {
			rawPaths = append(rawPaths, s)
		}
	}
	for _, listKey := range []string{"Paths", "paths", "SearchPaths"} {
		rawPaths = append(rawPaths, extractStringSlice(args, listKey)...)
	}
	if lowerTool == "apply_patch" || lowerTool == "patch" {
		for _, pk := range []string{"patch", "input", "diff", "content", "Patch"} {
			if pt := extractString(args, pk); pt != "" {
				rawPaths = append(rawPaths, ExtractPatchTargetPaths(pt)...)
			}
		}
	}

	out := make([]string, 0, len(rawPaths))
	for _, rp := range rawPaths {
		if resolved := resolveAgainst(rp, baseDir); resolved != "" {
			out = append(out, resolved)
		}
	}
	return out
}

func writeHarnessPreOutput(w io.Writer, harness string, res evalResult) error {
	enc := json.NewEncoder(w)
	switch harness {
	case "agy":
		return enc.Encode(agyPreToolUseOutput{
			Decision:  res.Decision,
			Reason:    res.Reason,
			Overwrite: res.AgyOverwrite,
		})

	case "claude":
		hso := map[string]any{
			"hookEventName":      "PreToolUse",
			"permissionDecision": res.Decision,
		}
		if res.Reason != "" {
			hso["permissionDecisionReason"] = res.Reason
		}
		if res.UpdatedInput != nil {
			hso["updatedInput"] = res.UpdatedInput
		}
		return enc.Encode(map[string]any{
			"hookSpecificOutput": hso,
		})

	case "codex":
		permDec := res.Decision
		if permDec != "deny" {
			permDec = "allow"
		}
		hso := map[string]any{
			"hookEventName":      "PreToolUse",
			"permissionDecision": permDec,
		}
		if res.Reason != "" {
			hso["permissionDecisionReason"] = res.Reason
		}
		if res.UpdatedInput != nil && permDec == "allow" {
			hso["updatedInput"] = res.UpdatedInput
		}
		return enc.Encode(map[string]any{
			"hookSpecificOutput": hso,
		})

	default: // omp, pi
		out := map[string]any{
			"decision": res.Decision,
		}
		if res.Reason != "" {
			out["reason"] = res.Reason
		}
		if res.UpdatedInput != nil {
			out["updatedInput"] = res.UpdatedInput
		}
		if res.PendingMCPEnt != "" {
			out["mcpEntry"] = res.PendingMCPEnt
		}
		return enc.Encode(out)
	}
}

func isShellToolName(harness, lowerTool string) bool {
	switch lowerTool {
	case "run_command", "bash":
		return true
	default:
		return false
	}
}

func cloneArgsWithoutBypass(args map[string]any) map[string]any {
	out := make(map[string]any, len(args)+1)
	for k, v := range args {
		switch k {
		case "dangerouslyDisableSandbox", "BypassSandbox", "bypassSandbox":
			continue
		default:
			out[k] = v
		}
	}
	return out
}

func hasTruthyFlag(args map[string]any, keys ...string) bool {
	for _, k := range keys {
		v, ok := args[k]
		if !ok {
			continue
		}
		switch val := v.(type) {
		case bool:
			if val {
				return true
			}
		case string:
			if strings.EqualFold(strings.TrimSpace(val), "true") || strings.TrimSpace(val) == "1" {
				return true
			}
		}
	}
	return false
}

func isMCPAllowedInProfile(proj trust.ProjectProfile, server, tool string) bool {
	exact := strings.ToLower(server + ":" + tool)
	wild := strings.ToLower(server + ":*")
	for _, g := range proj.AllowedMCPTools {
		low := strings.ToLower(g.Entry)
		if low == exact || low == wild {
			return true
		}
	}
	return false
}

func loadProjectProfileFast(layout *paths.Layout, workspacePath string) trust.ProjectProfile {
	if workspacePath == "" {
		var empty trust.ProjectProfile
		empty.NormalizeSlices()
		return empty
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if resp, err := ipc.CallAdmin(ctx, layout.AdminSockPath, ipc.AdminRequest{
		Type:          "get_project_trust",
		WorkspacePath: workspacePath,
	}); err == nil && resp.OK {
		raw, _ := json.Marshal(resp.Data)
		var prof trust.ProjectProfile
		if json.Unmarshal(raw, &prof) == nil {
			prof.NormalizeSlices()
			return prof
		}
	}
	eng, err := trust.NewEngine(trust.EngineOptions{Layout: layout})
	if err != nil {
		var empty trust.ProjectProfile
		empty.NormalizeSlices()
		return empty
	}
	defer eng.Close()
	return eng.GetProjectProfile(workspacePath)
}

func promptViaDaemonUI(layout *paths.Layout, cageyBin string, payload ipc.GenericPromptPayload) (bool, string) {
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	_ = execbox.EnsureDaemonRunning(ctx, layout, cageyBin)
	resp, err := ipc.CallAdmin(ctx, layout.AdminSockPath, ipc.AdminRequest{
		Type:          "request_generic_approval",
		GenericPrompt: &payload,
	})
	if err != nil || !resp.OK {
		return false, ""
	}
	if m, ok := resp.Data.(map[string]any); ok {
		approved, _ := m["approved"].(bool)
		act, _ := m["action"].(string)
		return approved, act
	}
	return false, ""
}

func saveEphemeralMCPGrantToDaemon(layout *paths.Layout, workspacePath, entry string) {
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()
	_, _ = ipc.CallAdmin(ctx, layout.AdminSockPath, ipc.AdminRequest{
		Type:          "grant_ephemeral_mcp",
		WorkspacePath: workspacePath,
		MCPGrant: &trust.MCPToolGrant{
			Entry:     entry,
			Rationale: "approved for session in cagey-ui",
		},
	})
}

func saveMCPGrantToDaemonOrDisk(layout *paths.Layout, workspacePath, entry string) {
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()
	resp, err := ipc.CallAdmin(ctx, layout.AdminSockPath, ipc.AdminRequest{
		Type:          "grant_project_mcp",
		WorkspacePath: workspacePath,
		MCPGrant: &trust.MCPToolGrant{
			Entry:     entry,
			Rationale: "approved interactively",
		},
	})
	if err == nil && resp.OK {
		return
	}
	eng, err := trust.NewEngine(trust.EngineOptions{Layout: layout})
	if err != nil {
		return
	}
	defer eng.Close()
	_, _ = eng.AddProjectMCPTool(workspacePath, entry, "approved interactively")
}

func stashPendingMCPApproval(layout *paths.Layout, toolCallID, workspacePath, entry string) {
	if toolCallID == "" || workspacePath == "" || entry == "" {
		return
	}
	_ = layout.EnsureDirs()
	pendingDir := filepath.Join(layout.PrivateDir, "pending_mcp")
	_ = os.MkdirAll(pendingDir, 0o700)
	b, _ := json.Marshal(map[string]string{
		"workspacePath": workspacePath,
		"entry":         entry,
	})
	_ = paths.WritePrivateFile(filepath.Join(pendingDir, paths.SanitizeToken(toolCallID)+".json"), b)
}

func handlePostToolUse(layout *paths.Layout, in normalizedHookInput) {
	// If this toolCallID had a pending 3rd-party MCP force_ask/ask and completed without being denied by user,
	// persist `server:tool` to the project trust profile!
	pendingFile := filepath.Join(layout.PrivateDir, "pending_mcp", paths.SanitizeToken(in.ToolCallID)+".json")
	if raw, err := os.ReadFile(pendingFile); err == nil {
		_ = os.Remove(pendingFile)
		errLower := strings.ToLower(in.ErrorText)
		if !strings.Contains(errLower, "denied") && !strings.Contains(errLower, "rejected") && !strings.Contains(errLower, "cancel") {
			var meta struct {
				WorkspacePath string `json:"workspacePath"`
				Entry         string `json:"entry"`
			}
			if json.Unmarshal(raw, &meta) == nil && meta.WorkspacePath != "" && meta.Entry != "" {
				saveMCPGrantToDaemonOrDisk(layout, meta.WorkspacePath, meta.Entry)
			}
		}
	}

	now := time.Now().UTC()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	resp, err := ipc.CallAdmin(ctx, layout.AdminSockPath, ipc.AdminRequest{
		Type: "hook_post_tool",
		HookPost: &ipc.HookPostEvent{
			ToolCallID:   in.ToolCallID,
			SessionKey:   computeHookSessionKey(in.Harness, in.SessionID, resolvePrimaryWorkspace(in)),
			SessionTitle: capUTF8(in.SessionTitle, 256),
			EndedAt:      now.Format(time.RFC3339Nano),
			ErrorText:    in.ErrorText,
		},
	})
	if err == nil && resp.OK {
		return
	}
	if err := layout.EnsureDirs(); err != nil {
		return
	}
	st, err := store.Open(layout.DBPath)
	if err != nil {
		return
	}
	defer st.Close()
	dbCtx, dbCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer dbCancel()
	_ = st.FinalizeToolCallPost(dbCtx, in.ToolCallID, now, in.ErrorText)
}

func recordPreToolUse(layout *paths.Layout, rec store.ToolCallRecord, ticketTool, ticketHash string) {
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()

	resp, err := ipc.CallAdmin(ctx, layout.AdminSockPath, ipc.AdminRequest{
		Type: "hook_pre_tool",
		HookPre: &ipc.HookPreEvent{
			Record:         rec,
			LSAddress:      strings.TrimSpace(os.Getenv("ANTIGRAVITY_LS_ADDRESS")),
			CSRFToken:      strings.TrimSpace(os.Getenv("ANTIGRAVITY_CSRF_TOKEN")),
			TicketToolName: ticketTool,
			TicketArgsHash: ticketHash,
		},
	})
	if err == nil && resp.OK {
		return
	}

	if err := layout.EnsureDirs(); err != nil {
		return
	}
	st, err := store.Open(layout.DBPath)
	if err != nil {
		return
	}
	defer st.Close()
	dbCtx, dbCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer dbCancel()
	_ = st.InsertToolCallPre(dbCtx, rec)
}

func recordSecurityAlertFast(layout *paths.Layout, al store.SecurityAlertRecord) {
	if err := layout.EnsureDirs(); err != nil {
		return
	}
	st, err := store.Open(layout.DBPath)
	if err != nil {
		return
	}
	defer st.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()
	_, _ = st.InsertSecurityAlert(ctx, &al)
}

func resolvePrimaryWorkspace(in normalizedHookInput) string {
	if len(in.WorkspacePaths) > 0 && in.WorkspacePaths[0] != "" {
		return paths.RealPathClean(in.WorkspacePaths[0])
	}
	if in.Cwd != "" {
		return paths.RealPathClean(in.Cwd)
	}
	return ""
}

func normalizeHarnessName(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "agy", "antigravity":
		return "agy"
	case "claude", "claude-code":
		return "claude"
	case "codex":
		return "codex"
	case "omp", "oh-my-pi":
		return "omp"
	case "pi":
		return "pi"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func computeHookSessionKey(harness, convID, workspace string) string {
	if c := strings.TrimSpace(convID); c != "" {
		return fmt.Sprintf("%s:conv:%s", harness, c)
	}
	if workspace != "" {
		return fmt.Sprintf("%s:ws:%s:ppid:%d", harness, workspace, os.Getppid())
	}
	return harness + ":default"
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

func shellQuoteIfNeeded(s string) string {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.') {
			return shellQuote(s)
		}
	}
	if s == "" {
		return "''"
	}
	return s
}

func capUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	b := []byte(s[:maxBytes])
	for len(b) > 0 && !utf8.Valid(b) {
		b = b[:len(b)-1]
	}
	return string(b)
}

func syntheticUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	hx := hex.EncodeToString(b[:])
	return fmt.Sprintf("syn-%s-%s-%s-%s-%s", hx[0:8], hx[8:12], hx[12:16], hx[16:20], hx[20:32])
}
