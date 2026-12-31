package hook

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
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
	Harness             string
	IsPost              bool
	SessionID           string
	SessionTitle        string
	WorkspacePaths      []string
	ArtifactDir         string
	Cwd                 string
	ModelName           string
	LastUserInput       string
	StepIdx             *int
	ToolCallID          string
	ToolCallIDSynthetic bool
	ToolName            string
	ToolArgs            map[string]any
	ErrorText           string
	HasUI               bool
}

type shellRewriteSpec struct {
	OrigCmd    string
	CmdKey     string
	ExecToken  string
	Harness    string
	SessionID  string
	ToolCallID string
	Workspace  string
	Cwd        string
	CageyBin   string
	BinExpr    string
}

type evalResult struct {
	Decision           string         // "allow" | "deny" | "ask" | "force_ask"
	Reason             string
	AgyOverwrite       map[string]any // shallow merge for agy
	UpdatedInput       map[string]any // full replacement for claude, codex, omp, pi
	BypassStripped     bool
	TicketToolName     string
	TicketArgsHash     string
	PendingMCPEnt      string // "server:tool" when prompting on unallowlisted 3rd-party MCP
	ShellRewrite       *shellRewriteSpec
	AlreadyRewritten   bool
	ExistingToolCallID string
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
	if res.AlreadyRewritten && in.ToolCallIDSynthetic {
		if res.ExistingToolCallID != "" {
			in.ToolCallID = res.ExistingToolCallID
		} else {
			in.ToolCallID = deterministicRewrittenToolCallID(sessionKey, fmt.Sprintf("%v", in.ToolArgs))
		}
	}
	argsJSON, targetSummary := redact.SanitizeToolArgs(in.ToolName, in.ToolArgs, cfg.Logging)

	status := "running"
	if res.Decision == "deny" {
		status = "denied"
	}

	var execToken string
	if res.ShellRewrite != nil && status == "running" && res.Decision == "allow" {
		execToken = res.ShellRewrite.ExecToken
	}

	effectiveCwd := paths.RealPathClean(in.Cwd)
	if effectiveCwd == "" {
		effectiveCwd = primaryWS
	}
	if res.ShellRewrite != nil && res.ShellRewrite.Cwd != "" {
		effectiveCwd = res.ShellRewrite.Cwd
	}

	rec := store.ToolCallRecord{
		ToolCallID:        in.ToolCallID,
		SessionKey:        sessionKey,
		Harness:           in.Harness,
		ConversationID:    in.SessionID,
		SessionTitle:      capUTF8(in.SessionTitle, 256),
		WorkspacePath:     primaryWS,
		Cwd:               effectiveCwd,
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
		ExecToken:         execToken,
	}

	var registered bool
	if !(res.AlreadyRewritten && hasExistingToolCallInStore(layout, sessionKey, rec.ToolCallID)) {
		registered = recordPreToolUse(layout, rec, res.TicketToolName, res.TicketArgsHash, execToken, in.ArtifactDir)
	}
	if res.ShellRewrite != nil {
		rewrittenCmd := finalizeShellRewrite(res.ShellRewrite, registered)
		if in.Harness == "agy" {
			if res.AgyOverwrite == nil {
				res.AgyOverwrite = map[string]any{}
			}
			res.AgyOverwrite[res.ShellRewrite.CmdKey] = rewrittenCmd
		} else {
			if res.UpdatedInput == nil {
				res.UpdatedInput = map[string]any{}
			}
			res.UpdatedInput[res.ShellRewrite.CmdKey] = rewrittenCmd
		}
	}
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
		out.ToolCallIDSynthetic = true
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
		return rewriteShellToolCall(in, primaryWS, projProfile, layout, cageyBin)
	}

	// 3. Out-of-Sandbox Built-In File / Search / Patch Tool Gating
	if isWrite, isFileOrPatch := classifyFileOrPatchTool(lowerTool); isFileOrPatch {
		targets := extractFileToolTargets(lowerTool, args, in.Cwd, primaryWS)
		for _, target := range targets {
			if denyMsg := checkOutOfSandboxPath(target, isWrite, in, primaryWS, projProfile, userHome, layout, cageyBin); denyMsg != "" {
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

func extractShellCommandStrict(harness string, args map[string]any) (cmdKey string, origCmd string, errReason string) {
	if args == nil {
		return "", "", "Blocked by cagey: shell tool call is missing a string command argument (fail-closed)."
	}
	if _, hasArgv := args["argv"]; hasArgv {
		return "", "", "Blocked by cagey: non-string argv command payload on shell tool is rejected (fail-closed)."
	}
	allCmdKeys := []string{"CommandLine", "commandLine", "command", "cmd"}
	for _, k := range allCmdKeys {
		if v, exists := args[k]; exists {
			if _, ok := v.(string); !ok {
				return "", "", fmt.Sprintf("Blocked by cagey: shell tool field %q must be a string, got %T (fail-closed).", k, v)
			}
		}
	}

	var priority []string
	if harness == "agy" {
		priority = []string{"CommandLine", "commandLine", "command", "cmd"}
	} else {
		priority = []string{"command", "cmd", "CommandLine", "commandLine"}
	}
	for _, k := range priority {
		if v, exists := args[k]; exists {
			if s, ok := v.(string); ok {
				return k, s, ""
			}
		}
	}
	return "", "", "Blocked by cagey: shell tool call is missing a string command field (fail-closed)."
}

func rewriteShellToolCall(
	in normalizedHookInput,
	primaryWS string,
	projProfile trust.ProjectProfile,
	layout *paths.Layout,
	cageyBin string,
) evalResult {
	args := in.ToolArgs
	bypassAttempted := hasTruthyFlag(args, "BypassSandbox", "bypassSandbox", "dangerouslyDisableSandbox")

	cmdKey, origCmd, cmdErr := extractShellCommandStrict(in.Harness, args)
	if cmdErr != "" {
		return evalResult{
			Decision:       "deny",
			Reason:         cmdErr,
			BypassStripped: bypassAttempted,
		}
	}

	sessionID := in.SessionID
	if sessionID == "" {
		sessionID = "default"
	}
	baseCwd := paths.RealPathClean(in.Cwd)
	if baseCwd == "" {
		baseCwd = primaryWS
	}
	cwd := baseCwd
	if argDir := strings.TrimSpace(extractString(args, "workdir", "cwd", "Cwd")); argDir != "" {
		if resolved := resolveAgainst(argDir, baseCwd); resolved != "" {
			cwd = resolved
		}
	}

	binExpr := resolveCompactCageyBin(cageyBin, os.Getenv("PATH"), primaryWS, in.WorkspacePaths, cwd, projProfile)
	alreadyRewritten, existingTCID := matchAlreadyCageyExecForBin(origCmd, cageyBin, binExpr, layout, in.Harness, sessionID, in.ToolCallID, in.ToolCallIDSynthetic, primaryWS, cwd)
	var rewriteSpec *shellRewriteSpec
	if !alreadyRewritten {
		rewriteSpec = &shellRewriteSpec{
			OrigCmd:    origCmd,
			CmdKey:     cmdKey,
			ExecToken:  newExecToken(),
			Harness:    in.Harness,
			SessionID:  sessionID,
			ToolCallID: in.ToolCallID,
			Workspace:  primaryWS,
			Cwd:        cwd,
			CageyBin:   cageyBin,
			BinExpr:    binExpr,
		}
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
			cmdKey:          origCmd,
			"BypassSandbox": false,
		}
		return evalResult{
			Decision:           "allow",
			AgyOverwrite:       ow,
			BypassStripped:     bypassAttempted,
			ShellRewrite:       rewriteSpec,
			AlreadyRewritten:   alreadyRewritten,
			ExistingToolCallID: existingTCID,
		}

	default: // claude, codex, omp, pi
		updated := cloneArgsWithoutBypass(args)
		updated[cmdKey] = origCmd
		return evalResult{
			Decision:           "allow",
			UpdatedInput:       updated,
			BypassStripped:     bypassAttempted,
			ShellRewrite:       rewriteSpec,
			AlreadyRewritten:   alreadyRewritten,
			ExistingToolCallID: existingTCID,
		}
	}
}

func resolveCompactCageyBin(
	cageyBin string,
	pathEnv string,
	primaryWS string,
	workspacePaths []string,
	cwd string,
	projProfile trust.ProjectProfile,
) string {
	if cageyBin == "" || cageyBin == "cagey" {
		return "cagey"
	}
	wantBin := paths.RealPathClean(cageyBin)
	if wantBin == "" || strings.TrimSpace(pathEnv) == "" {
		return shellQuote(cageyBin)
	}

	var writableRoots []string
	addWritableRoot := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		if clean := filepath.Clean(p); filepath.IsAbs(clean) && clean != "/" {
			writableRoots = append(writableRoots, clean)
		}
		if real := paths.RealPathClean(p); real != "" && real != "/" {
			writableRoots = append(writableRoots, real)
		}
	}

	addWritableRoot("/tmp")
	addWritableRoot("/private/tmp")
	addWritableRoot(os.Getenv("TMPDIR"))
	addWritableRoot(primaryWS)
	for _, ws := range workspacePaths {
		addWritableRoot(ws)
	}
	addWritableRoot(cwd)
	for _, m := range projProfile.FilesystemMounts {
		if strings.EqualFold(strings.TrimSpace(m.Mode), "read-write") {
			addWritableRoot(m.Path)
		}
	}

	isSandboxWritable := func(p string) bool {
		cleanP := filepath.Clean(p)
		realP := paths.RealPathClean(p)
		for _, root := range writableRoots {
			if isWithinDir(cleanP, root) || isWithinDir(realP, root) {
				return true
			}
		}
		return false
	}

	if isSandboxWritable(wantBin) || isSandboxWritable(cageyBin) {
		return shellQuote(cageyBin)
	}

	for _, entry := range filepath.SplitList(pathEnv) {
		if entry == "" || !filepath.IsAbs(entry) {
			return shellQuote(cageyBin)
		}
		if isSandboxWritable(entry) {
			return shellQuote(cageyBin)
		}
		candidate := filepath.Join(entry, "cagey")
		if _, err := os.Lstat(candidate); err == nil {
			if fi, sErr := os.Stat(candidate); sErr == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 && paths.RealPathClean(candidate) == wantBin {
				return "cagey"
			}
			return shellQuote(cageyBin)
		}
	}
	return shellQuote(cageyBin)
}

func finalizeShellRewrite(spec *shellRewriteSpec, registered bool) string {
	binExpr := spec.BinExpr
	if binExpr == "" {
		binExpr = resolveCompactCageyBin(spec.CageyBin, os.Getenv("PATH"), spec.Workspace, nil, spec.Cwd, trust.ProjectProfile{})
	}
	if registered && spec.ExecToken != "" {
		return fmt.Sprintf("%s -c %s -x %s", binExpr, shellQuote(spec.OrigCmd), spec.ExecToken)
	}
	return buildStatelessCageyCommandLine(binExpr, spec.Harness, spec.SessionID, spec.ToolCallID, spec.Workspace, spec.Cwd, spec.OrigCmd)
}

func buildStatelessTrailingFlags(harness, sessionID, toolCallID, workspace, cwd string) string {
	var parts []string
	parts = append(parts, "--harness="+shellQuoteIfNeeded(harness))
	parts = append(parts, "--session="+shellQuoteIfNeeded(sessionID))
	if toolCallID != "" {
		parts = append(parts, "--tool-call-id="+shellQuoteIfNeeded(toolCallID))
	}
	if workspace != "" {
		parts = append(parts, "--workspace="+shellQuote(workspace))
	}
	if cwd != "" && cwd != workspace {
		parts = append(parts, "--cwd="+shellQuote(cwd))
	}
	return " " + strings.Join(parts, " ")
}

func buildStatelessCageyCommandLine(binExpr, harness, sessionID, toolCallID, workspace, cwd, origCmd string) string {
	return binExpr + " -c " + shellQuote(origCmd) + buildStatelessTrailingFlags(harness, sessionID, toolCallID, workspace, cwd)
}

// parseShellQuotedLiteral strictly parses a single-quoted literal emitted by shellQuote(s):
// one or more `'...'` segments joined EXCLUSIVELY by `"'\"'\"'"` (i.e. `'"'"'`), with zero
// parameter/command expansions, backslashes, or unquoted characters.
func parseShellQuotedLiteral(s string, start int) (decoded string, nextPos int, ok bool) {
	if start >= len(s) || s[start] != '\'' {
		return "", 0, false
	}
	pos := start + 1
	var b strings.Builder
	for {
		closeRel := strings.IndexByte(s[pos:], '\'')
		if closeRel < 0 {
			return "", 0, false
		}
		b.WriteString(s[pos : pos+closeRel])
		pos += closeRel + 1 // consume closing `'`
		if strings.HasPrefix(s[pos:], "\"'\"'") {
			b.WriteByte('\'')
			pos += 4 // consume `"'"'` (final `'` opens the next `'...'` segment)
			continue
		}
		break
	}
	if pos < len(s) && s[pos] != ' ' {
		return "", 0, false
	}
	return b.String(), pos, true
}

func isLowerHexExecToken(tok string) bool {
	if len(tok) != 24 {
		return false
	}
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func lookupLiveExecTokenInStore(layout *paths.Layout, tok, harness, sessionID, toolCallID, primaryWS, cwd string) (bool, string) {
	if layout == nil || layout.DBPath == "" {
		return false, ""
	}
	st, err := store.OpenReadOnly(layout.DBPath)
	if err != nil {
		return false, ""
	}
	defer st.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if !st.HasLiveExecToken(ctx, tok, harness, sessionID, toolCallID, primaryWS, cwd) {
		return false, ""
	}
	var recTCID string
	_ = st.DB().QueryRowContext(ctx, `SELECT tool_call_id FROM tool_calls WHERE exec_token = ? LIMIT 1`, tok).Scan(&recTCID)
	return true, recTCID
}

func hasExistingToolCallInStore(layout *paths.Layout, sessionKey, toolCallID string) bool {
	if layout == nil || layout.DBPath == "" || strings.TrimSpace(toolCallID) == "" {
		return false
	}
	st, err := store.OpenReadOnly(layout.DBPath)
	if err != nil {
		return false
	}
	defer st.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if tc, err := st.GetToolCallByID(ctx, toolCallID); err == nil && tc != nil {
		return true
	}
	if sessionKey != "" {
		scoped := store.ScopedToolCallID(sessionKey, toolCallID)
		if scoped != toolCallID {
			if tc, err := st.GetToolCallByID(ctx, scoped); err == nil && tc != nil {
				return true
			}
		}
	}
	return false
}

func deterministicRewrittenToolCallID(sessionKey, payload string) string {
	sum := sha256.Sum256([]byte(sessionKey + "\x00" + payload))
	hx := hex.EncodeToString(sum[:16])
	return fmt.Sprintf("syn-%s-%s-4%s-8%s-%s", hx[0:8], hx[8:12], hx[13:16], hx[17:20], hx[20:32])
}

func isSyntheticToolCallID(s string) bool {
	if len(s) != 40 || !strings.HasPrefix(s, "syn-") {
		return false
	}
	for i := 4; i < len(s); i++ {
		c := s[i]
		switch i {
		case 12, 17, 22, 27:
			if c != '-' {
				return false
			}
		default:
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				return false
			}
		}
	}
	return true
}

func buildLegacyExecFlags(harness, sessionID, toolCallID, workspace, cwd string, includeEqualCwd bool) string {
	var parts []string
	parts = append(parts, "--harness="+shellQuoteIfNeeded(harness))
	parts = append(parts, "--session="+shellQuoteIfNeeded(sessionID))
	if toolCallID != "" {
		parts = append(parts, "--tool-call-id="+shellQuoteIfNeeded(toolCallID))
	}
	if workspace != "" {
		parts = append(parts, "--workspace="+shellQuote(workspace))
	}
	if cwd != "" && (includeEqualCwd || cwd != workspace) {
		parts = append(parts, "--cwd="+shellQuote(cwd))
	}
	return " " + strings.Join(parts, " ")
}

func isAlreadyCageyExec(
	cmd, cageyBin string,
	layout *paths.Layout,
	harness, sessionID, toolCallID, primaryWS, cwd string,
) bool {
	var proj trust.ProjectProfile
	if layout != nil && primaryWS != "" {
		proj = loadProjectProfileFast(layout, primaryWS)
	}
	var wsList []string
	if primaryWS != "" {
		wsList = []string{primaryWS}
	}
	binExpr := resolveCompactCageyBin(cageyBin, os.Getenv("PATH"), primaryWS, wsList, cwd, proj)
	return isAlreadyCageyExecForBin(cmd, cageyBin, binExpr, layout, harness, sessionID, toolCallID, toolCallID == "" || isSyntheticToolCallID(toolCallID), primaryWS, cwd)
}

func isAlreadyCageyExecForBin(
	cmd, cageyBin, binExpr string,
	layout *paths.Layout,
	harness, sessionID, toolCallID string,
	toolCallIDSynthetic bool,
	primaryWS, cwd string,
) bool {
	ok, _ := matchAlreadyCageyExecForBin(cmd, cageyBin, binExpr, layout, harness, sessionID, toolCallID, toolCallIDSynthetic, primaryWS, cwd)
	return ok
}

func matchAlreadyCageyExecForBin(
	cmd, cageyBin, binExpr string,
	layout *paths.Layout,
	harness, sessionID, toolCallID string,
	toolCallIDSynthetic bool,
	primaryWS, cwd string,
) (bool, string) {
	trimmed := strings.Trim(cmd, " \t")
	if trimmed == "" {
		return false, ""
	}
	var allowedBins []string
	if binExpr == "cagey" {
		allowedBins = append(allowedBins, "cagey", "'cagey'")
	}
	if cageyBin != "" && cageyBin != "cagey" {
		allowedBins = append(allowedBins, shellQuote(cageyBin))
		if shellQuoteIfNeeded(cageyBin) == cageyBin {
			allowedBins = append(allowedBins, cageyBin)
		}
	}

	candidateToolCallIDs := func(rem string) []string {
		if !toolCallIDSynthetic {
			return []string{toolCallID}
		}
		out := []string{""}
		if toolCallID != "" {
			out = append(out, toolCallID)
		}
		wantBefore := " --harness=" + shellQuoteIfNeeded(harness) + " --session=" + shellQuoteIfNeeded(sessionID) + " --tool-call-id="
		if strings.HasPrefix(rem, wantBefore) && len(rem) >= len(wantBefore)+40 {
			cand := rem[len(wantBefore) : len(wantBefore)+40]
			if isSyntheticToolCallID(cand) && cand != toolCallID {
				out = append(out, cand)
			}
		}
		return out
	}

	checkTCID := toolCallID
	if toolCallIDSynthetic {
		checkTCID = "syn-00000000-0000-4000-8000-000000000000"
	}

	for _, b := range allowedBins {
		// A & C: Command-first `<bin> -c '<origCmd>' ...`
		if prefix := b + " -c "; strings.HasPrefix(trimmed, prefix) {
			_, nextPos, ok := parseShellQuotedLiteral(trimmed, len(prefix))
			if !ok || nextPos >= len(trimmed) || trimmed[nextPos] != ' ' {
				return false, ""
			}
			rem := trimmed[nextPos:]

			// 1. Exact stateless offline rewrite matching this hook envelope's full attribution.
			for _, candTC := range candidateToolCallIDs(rem) {
				if rem == buildStatelessTrailingFlags(harness, sessionID, candTC, primaryWS, cwd) {
					return true, candTC
				}
			}

			// 2. Exact compact token form (` -x <24-lowercase-hex>` reaching EOF) verified live in traffic.db.
			if strings.HasPrefix(rem, " -x ") {
				tok := rem[len(" -x "):]
				if isLowerHexExecToken(tok) {
					if ok, recTCID := lookupLiveExecTokenInStore(layout, tok, harness, sessionID, checkTCID, primaryWS, cwd); ok {
						return true, recTCID
					}
				}
			}
			return false, ""
		}

		// B: Token-first `<bin> -x <24-lowercase-hex> -c '<origCmd>'` reaching exact EOF + live in traffic.db.
		if prefix := b + " -x "; strings.HasPrefix(trimmed, prefix) {
			pos := len(prefix)
			if len(trimmed) <= pos+24+len(" -c ") {
				return false, ""
			}
			tok := trimmed[pos : pos+24]
			if !isLowerHexExecToken(tok) || !strings.HasPrefix(trimmed[pos+24:], " -c ") {
				return false, ""
			}
			_, endPos, ok := parseShellQuotedLiteral(trimmed, pos+24+len(" -c "))
			if !ok || endPos != len(trimmed) {
				return false, ""
			}
			return lookupLiveExecTokenInStore(layout, tok, harness, sessionID, checkTCID, primaryWS, cwd)
		}

		// D: Genuine legacy `<bin> exec --harness=<h> --session=<s> [--tool-call-id=<tid>] --workspace='<ws>' [--cwd='<cwd>'] -c '<origCmd>'`.
		if prefix := b + " exec "; strings.HasPrefix(trimmed, prefix) {
			rem := trimmed[len(b+" exec"):]
			for _, candTC := range candidateToolCallIDs(rem) {
				for _, includeEqualCwd := range []bool{true, false} {
					flagPrefix := buildLegacyExecFlags(harness, sessionID, candTC, primaryWS, cwd, includeEqualCwd) + " -c "
					if strings.HasPrefix(rem, flagPrefix) {
						_, endPos, ok := parseShellQuotedLiteral(rem, len(flagPrefix))
						if ok && endPos == len(rem) {
							return true, candTC
						}
					}
				}
			}
			return false, ""
		}
	}
	return false, ""
}

func checkOutOfSandboxPath(
	resolvedTarget string,
	isWrite bool,
	in normalizedHookInput,
	primaryWS string,
	proj trust.ProjectProfile,
	userHome string,
	layout *paths.Layout,
	cageyBin string,
) string {
	if resolvedTarget == "" {
		return ""
	}

	// 0. Write-protect the active cagey binary (even if built inside workspace or a read-write mount).
	if isWrite && strings.TrimSpace(cageyBin) != "" && cageyBin != "cagey" {
		realBin := paths.RealPathClean(cageyBin)
		cleanBin := filepath.Clean(strings.TrimSpace(cageyBin))
		if (realBin != "" && filepath.IsAbs(realBin) && resolvedTarget == realBin) ||
			(filepath.IsAbs(cleanBin) && resolvedTarget == cleanBin) {
			return fmt.Sprintf("Blocked by cagey: %s resolves to the protected cagey binary (%s), which is write-protected.", resolvedTarget, realBin)
		}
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
		if res.Decision == "deny" {
			hso := map[string]any{
				"hookEventName":      "PreToolUse",
				"permissionDecision": "deny",
			}
			if res.Reason != "" {
				hso["permissionDecisionReason"] = res.Reason
			}
			return enc.Encode(map[string]any{
				"hookSpecificOutput": hso,
			})
		}
		if res.UpdatedInput != nil {
			hso := map[string]any{
				"hookEventName":      "PreToolUse",
				"permissionDecision": "allow",
				"updatedInput":       res.UpdatedInput,
			}
			if res.Reason != "" {
				hso["permissionDecisionReason"] = res.Reason
			}
			return enc.Encode(map[string]any{
				"hookSpecificOutput": hso,
			})
		}
		// Codex rejects standalone `permissionDecision: "allow"` without `updatedInput`;
		// exit 0 with empty JSON `{}` to allow unmodified tool calls cleanly.
		return enc.Encode(map[string]any{})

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
	case "run_command", "bash", "exec_command", "shell_command", "shell", "local_shell":
		return true
	default:
		return false
	}
}

func cloneArgsWithoutBypass(args map[string]any) map[string]any {
	out := make(map[string]any, len(args)+1)
	for k, v := range args {
		switch k {
		case "dangerouslyDisableSandbox", "BypassSandbox", "bypassSandbox",
			"CommandLine", "commandLine", "command", "cmd":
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
	ctx, cancel := context.WithTimeout(context.Background(), 230*time.Second)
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
	sessionKey := computeHookSessionKey(in.Harness, in.SessionID, resolvePrimaryWorkspace(in))
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	resp, err := ipc.CallAdmin(ctx, layout.AdminSockPath, ipc.AdminRequest{
		Type: "hook_post_tool",
		HookPost: &ipc.HookPostEvent{
			ToolCallID:   in.ToolCallID,
			SessionKey:   sessionKey,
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
	_ = st.FinalizeToolCallPostForSession(dbCtx, in.ToolCallID, sessionKey, now, in.ErrorText)
}

func recordPreToolUse(layout *paths.Layout, rec store.ToolCallRecord, ticketTool, ticketHash, execToken, artifactDir string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()

	resp, err := ipc.CallAdmin(ctx, layout.AdminSockPath, ipc.AdminRequest{
		Type: "hook_pre_tool",
		HookPre: &ipc.HookPreEvent{
			Record:         rec,
			ExecToken:      execToken,
			LSAddress:      strings.TrimSpace(os.Getenv("ANTIGRAVITY_LS_ADDRESS")),
			CSRFToken:      strings.TrimSpace(os.Getenv("ANTIGRAVITY_CSRF_TOKEN")),
			ArtifactDir:    strings.TrimSpace(artifactDir),
			TicketToolName: ticketTool,
			TicketArgsHash: ticketHash,
		},
	})
	if err == nil && resp.OK {
		if execToken == "" {
			return false
		}
		if m, ok := resp.Data.(map[string]any); ok {
			if reg, ok := m["execTokenRegistered"].(bool); ok && reg {
				return true
			}
		}
		return false
	}

	if err := layout.EnsureDirs(); err != nil {
		return false
	}
	st, err := store.Open(layout.DBPath)
	if err != nil {
		return false
	}
	defer st.Close()
	dbCtx, dbCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer dbCancel()
	rec.ExecToken = ""
	_ = st.InsertToolCallPre(dbCtx, rec)
	return false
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

func newExecToken() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return ""
	}
	return hex.EncodeToString(b[:])
}

func syntheticUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	hx := hex.EncodeToString(b[:])
	return fmt.Sprintf("syn-%s-%s-%s-%s-%s", hx[0:8], hx[8:12], hx[12:16], hx[16:20], hx[20:32])
}
