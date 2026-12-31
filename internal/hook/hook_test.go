package hook

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/bgeesaman/cagey/internal/approval"
	"github.com/bgeesaman/cagey/internal/daemon"
	"github.com/bgeesaman/cagey/internal/harness"
	"github.com/bgeesaman/cagey/internal/ipc"
	"github.com/bgeesaman/cagey/internal/paths"
	"github.com/bgeesaman/cagey/internal/store"
	"github.com/bgeesaman/cagey/internal/trust"
)

type (
	storeRecordAlias = store.ToolCallRecord
	ipcHarnessAlias  = harness.HarnessCoverage
	ipcApprovalAlias = approval.Manager
)

func TestHookContractsAllFiveHarnesses(t *testing.T) {
	tmp := t.TempDir()
	layout, err := paths.NewLayout(filepath.Join(tmp, "cagey-home"))
	if err != nil {
		t.Fatal(err)
	}
	fakeHome := filepath.Join(tmp, "home")
	ws := filepath.Join(fakeHome, "code", "demo")
	fakeSSH := filepath.Join(fakeHome, ".ssh")
	for _, d := range []string{ws, fakeSSH} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(ws, ".env"), []byte("SECRET=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fakeSSH, "id_ed25519"), []byte("KEY"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Create a symlink inside workspace pointing to ~/.ssh to verify symlink escape defeat!
	symEscape := filepath.Join(ws, "sneaky-ssh")
	if err := os.Symlink(fakeSSH, symEscape); err != nil {
		t.Fatal(err)
	}

	runHook := func(harness string, payload map[string]any) map[string]any {
		t.Helper()
		b, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := Execute(bytes.NewReader(b), &out, Options{
			Harness:         harness,
			Layout:          layout,
			CageyBinaryPath: "/opt/homebrew/bin/cagey",
			UserHome:        fakeHome,
		}); err != nil {
			t.Fatalf("Execute(%s): %v", harness, err)
		}
		var res map[string]any
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatalf("parse output(%s): %v (%s)", harness, err, out.String())
		}
		return res
	}

	// 1. AGY: strict protojson `overwrite` strips BypassSandbox and rewrites CommandLine to `cagey exec`
	agyOut := runHook("agy", map[string]any{
		"hookEventName":  "PreToolUse",
		"conversationId": "conv-1",
		"workspacePaths": []string{ws},
		"cwd":            ws,
		"toolCall": map[string]any{
			"id":   "tc-1",
			"name": "run_command",
			"args": map[string]any{
				"CommandLine":   "go test ./...",
				"BypassSandbox": true,
			},
		},
	})
	if agyOut["decision"] != "allow" {
		t.Fatalf("agy decision=%v, want allow", agyOut["decision"])
	}
	// Verify ONLY valid agy protojson keys exist
	for k := range agyOut {
		if k != "decision" && k != "reason" && k != "overwrite" {
			t.Fatalf("invalid top-level agy protojson key %q in %#v", k, agyOut)
		}
	}
	ow := agyOut["overwrite"].(map[string]any)
	agyCmd, _ := ow["CommandLine"].(string)
	if ow["BypassSandbox"] != false || !strings.Contains(agyCmd, " -c 'go test ./...' --harness=agy --session=conv-1") {
		t.Fatalf("unexpected agy overwrite: %#v", ow)
	}
	if strings.Contains(agyCmd, "--cwd=") {
		t.Fatalf("expected --cwd omitted when cwd == workspace: %q", agyCmd)
	}

	// 2. AGY `git push` routes to cagey-ui (and fails closed with `deny` when unapproved / daemon offline)!
	agyPush := runHook("agy", map[string]any{
		"hookEventName":  "PreToolUse",
		"conversationId": "conv-1",
		"workspacePaths": []string{ws},
		"cwd":            ws,
		"toolCall": map[string]any{
			"id":   "tc-push",
			"name": "run_command",
			"args": map[string]any{
				"CommandLine": "git status && git -C . push origin main",
			},
		},
	})
	if agyPush["decision"] != "deny" {
		t.Fatalf("expected fail-closed deny on unapproved git push, got %#v", agyPush)
	}

	// 2b. Valid `cagey` request_* tool passes PreToolUse with `allow` (no terminal prompt!) so `cagey mcp` prompts via `cagey-ui`!
	claudeValidReq := runHook("claude", map[string]any{
		"hook_event_name": "PreToolUse",
		"session_id":      "cl-1",
		"cwd":             ws,
		"tool_name":       "mcp__cagey__request_credential_binding",
		"tool_input": map[string]any{
			"provider":  "gcloud",
			"hosts":     []any{"cloudscheduler.googleapis.com"},
			"methods":   []any{"GET"},
			"rationale": "list Cloud Scheduler jobs",
		},
	})
	if claudeValidReq["hookSpecificOutput"].(map[string]any)["permissionDecision"] != "allow" {
		t.Fatalf("expected claude PreToolUse allow (delegating prompt to cagey-ui), got %#v", claudeValidReq)
	}

	// 3. CLAUDE: full `updatedInput` replacement preserving `timeout`, `description`, `run_in_background` while stripping `dangerouslyDisableSandbox`
	claudeOut := runHook("claude", map[string]any{
		"hook_event_name": "PreToolUse",
		"session_id":      "cl-sess-9",
		"cwd":             ws,
		"tool_name":       "Bash",
		"tool_use_id":     "tu-99",
		"tool_input": map[string]any{
			"command":                   "npm test",
			"timeout":                   120000,
			"description":               "Run unit tests",
			"run_in_background":         true,
			"dangerouslyDisableSandbox": true,
		},
	})
	hso := claudeOut["hookSpecificOutput"].(map[string]any)
	if hso["permissionDecision"] != "allow" {
		t.Fatalf("claude permissionDecision=%v", hso["permissionDecision"])
	}
	upd := hso["updatedInput"].(map[string]any)
	if _, hasDanger := upd["dangerouslyDisableSandbox"]; hasDanger {
		t.Fatalf("dangerouslyDisableSandbox was not stripped: %#v", upd)
	}
	if upd["description"] != "Run unit tests" || upd["run_in_background"] != true || !strings.Contains(upd["command"].(string), " -c 'npm test' --harness=claude") {
		t.Fatalf("claude updatedInput lost sibling fields or missing compact cagey rewrite: %#v", upd)
	}

	// 4. CODEX: `updatedInput` + `permissionDecision: "allow"` on Bash, and `apply_patch` blocks `.env` & outside-workspace targets!
	codexBash := runHook("codex", map[string]any{
		"hook_event_name": "PreToolUse",
		"session_id":      "cx-1",
		"cwd":             ws,
		"tool_name":       "Bash",
		"tool_input": map[string]any{
			"command": "cargo check",
		},
	})
	cxHSO := codexBash["hookSpecificOutput"].(map[string]any)
	if cxHSO["permissionDecision"] != "allow" || !strings.Contains(cxHSO["updatedInput"].(map[string]any)["command"].(string), "--harness=codex") {
		t.Fatalf("unexpected codex Bash output: %#v", codexBash)
	}

	codexPatchEnv := runHook("codex", map[string]any{
		"hook_event_name": "PreToolUse",
		"session_id":      "cx-1",
		"cwd":             ws,
		"tool_name":       "apply_patch",
		"tool_input": map[string]any{
			"patch": "*** Begin Patch\n*** Update File: .env\n@@\n-SECRET=1\n+SECRET=2\n*** End Patch",
		},
	})
	if codexPatchEnv["hookSpecificOutput"].(map[string]any)["permissionDecision"] != "deny" {
		t.Fatalf("expected apply_patch on .env to be denied: %#v", codexPatchEnv)
	}

	// Codex rejects bare `permissionDecision: "allow"` without `updatedInput` -> unmodified allow must return `{}`!
	codexSafeRead := runHook("codex", map[string]any{
		"hook_event_name": "PreToolUse",
		"session_id":      "cx-1",
		"cwd":             ws,
		"tool_name":       "read_file",
		"tool_input": map[string]any{
			"path": filepath.Join(ws, "README.md"),
		},
	})
	if len(codexSafeRead) != 0 {
		t.Fatalf("expected empty JSON {} for unmodified codex allow, got %#v", codexSafeRead)
	}

	// 5.OMP & PI: `bash` rewrite + symlink crown-jewel escape blocked + 3rd-party MCP `ask` + pre-screener auto-deny wildcard!
	for _, h := range []string{"omp", "pi"} {
		piBash := runHook(h, map[string]any{
			"hookEventName": "PreToolUse",
			"sessionId":     h + "-s1",
			"cwd":           ws,
			"hasUI":         true,
			"toolName":      "bash",
			"toolInput":     map[string]any{"command": "ls -la"},
		})
		if piBash["decision"] != "allow" || !strings.Contains(piBash["updatedInput"].(map[string]any)["command"].(string), "--harness="+h) {
			t.Fatalf("%s bash rewrite failed: %#v", h, piBash)
		}

		// Symlink escape `sneaky-ssh/id_ed25519` inside workspace -> DENIED!
		piSym := runHook(h, map[string]any{
			"hookEventName": "PreToolUse",
			"sessionId":     h + "-s1",
			"cwd":           ws,
			"toolName":      "read",
			"toolInput":     map[string]any{"path": filepath.Join(ws, "sneaky-ssh", "id_ed25519")},
		})
		if piSym["decision"] != "deny" || !strings.Contains(piSym["reason"].(string), "crown-jewel") {
			t.Fatalf("%s symlink crown-jewel escape was NOT blocked: %#v", h, piSym)
		}
	}

	// 6. Pre-screener auto-denies wildcard `host: "*"`, broad `$HOME` mount, and `bash -c` host command without prompting!
	for _, badArgs := range []struct {
		tool string
		args map[string]any
	}{
		{"mcp__cagey__request_network_access", map[string]any{"host": "*", "methods": []any{"GET"}, "rationale": "need internet"}},
		{"mcp__cagey__request_network_access", map[string]any{"host": "*.com", "methods": []any{"GET"}, "rationale": "too broad"}},
		{"mcp__cagey__request_sandbox_mount", map[string]any{"path": fakeHome, "mode": "read-only", "rationale": "whole home"}},
		{"mcp__cagey__request_host_command", map[string]any{"argv": []any{"bash", "-c", "id"}, "rationale": "shell wrapper"}},
		{"mcp__cagey__request_host_command", map[string]any{"argv": []any{"/usr/bin/env", "SSH_AUTH_SOCK=" + filepath.Join(fakeHome, ".ssh/agent.sock"), "git", "push"}, "rationale": "env wrapper"}},
		{"mcp__cagey__request_host_command", map[string]any{"argv": []any{"git", "--config-env=KEY=" + filepath.Join(fakeHome, ".ssh/id_ed25519")}, "rationale": "key=path crown jewel"}},
	} {
		res := runHook("claude", map[string]any{
			"hook_event_name": "PreToolUse",
			"session_id":      "cl-1",
			"cwd":             ws,
			"tool_name":       badArgs.tool,
			"tool_input":      badArgs.args,
		})
		if res["hookSpecificOutput"].(map[string]any)["permissionDecision"] != "deny" {
			t.Fatalf("expected pre-screener auto-deny for %s (%v), got %#v", badArgs.tool, badArgs.args, res)
		}
	}

	// 7. 3rd-party MCP tool routes to cagey-ui (fails closed with `deny` when unapproved) and automatically allows once saved in project trust!
	mcpPre := runHook("agy", map[string]any{
		"hookEventName":  "PreToolUse",
		"conversationId": "conv-mcp",
		"workspacePaths": []string{ws},
		"cwd":            ws,
		"toolCall": map[string]any{
			"id":   "tc-mcp-1",
			"name": "call_mcp_tool",
			"args": map[string]any{
				"ServerName": "google-drive",
				"ToolName":   "search_files",
				"Arguments":  map[string]any{"query": "roadmap"},
			},
		},
	})
	if mcpPre["decision"] != "deny" {
		t.Fatalf("expected fail-closed deny on unapproved 3rd-party MCP tool, got %#v", mcpPre)
	}
	eng, err := trust.NewEngine(trust.EngineOptions{Layout: layout})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := eng.AddProjectMCPTool(ws, "google-drive:search_files", "approved in cagey-ui"); err != nil {
		t.Fatal(err)
	}
	_ = eng.Close()
	// Next call to google-drive:search_files in same project is automatically allowed!
	mcpNext := runHook("agy", map[string]any{
		"hookEventName":  "PreToolUse",
		"conversationId": "conv-mcp",
		"workspacePaths": []string{ws},
		"cwd":            ws,
		"toolCall": map[string]any{
			"id":   "tc-mcp-2",
			"name": "call_mcp_tool",
			"args": map[string]any{
				"ServerName": "google-drive",
				"ToolName":   "search_files",
			},
		},
	})
	if mcpNext["decision"] != "allow" {
		t.Fatalf("expected allow after project MCP grant persisted, got %#v", mcpNext)
	}
}

func TestHookCompactTokenRewriteWithDaemon(t *testing.T) {
	// Short $TMPDIR path so Unix domain sockets stay well below macOS 104-byte sun_path limit inside Seatbelt.
	tmp, err := os.MkdirTemp("", "cghook-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmp)

	layout, err := paths.NewLayout(filepath.Join(tmp, "ch"))
	if err != nil {
		t.Fatal(err)
	}
	fakeHome := filepath.Join(tmp, "home")
	ws := filepath.Join(fakeHome, "repo")
	subDir := filepath.Join(ws, "pkg", "sub")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}

	cfg := paths.DefaultConfig()
	cfg.Address = "127.0.0.1:0"

	d, err := daemon.New(daemon.Options{
		Layout:           layout,
		ConfigOverride:   &cfg,
		UserHomeOverride: fakeHome,
		SuperviseUI:      false,
	})
	if err != nil {
		t.Fatalf("daemon.New: %v", err)
	}
	if err := d.IPCServer().Start(); err != nil {
		_ = d.Close()
		t.Fatalf("IPCServer.Start: %v", err)
	}
	defer d.Close()

	customBin := filepath.Join(tmp, "custom-cagey")
	tokenRe := regexp.MustCompile(` -x ([0-9a-f]{24})$`)

	runShellHook := func(harness, sessID, tcID, cwd, cmd string) string {
		t.Helper()
		var payload map[string]any
		if harness == "agy" {
			payload = map[string]any{
				"hookEventName":  "PreToolUse",
				"conversationId": sessID,
				"workspacePaths": []string{ws},
				"cwd":            cwd,
				"toolCall": map[string]any{
					"id":   tcID,
					"name": "run_command",
					"args": map[string]any{
						"CommandLine":   cmd,
						"BypassSandbox": true,
					},
				},
			}
		} else {
			payload = map[string]any{
				"hook_event_name": "PreToolUse",
				"session_id":      sessID,
				"workspace_path":  ws,
				"cwd":             cwd,
				"tool_name":       "Bash",
				"tool_use_id":     tcID,
				"tool_input": map[string]any{
					"command": cmd,
				},
			}
		}
		b, _ := json.Marshal(payload)
		var out bytes.Buffer
		if err := Execute(bytes.NewReader(b), &out, Options{
			Harness:         harness,
			Layout:          layout,
			CageyBinaryPath: customBin,
			UserHome:        fakeHome,
		}); err != nil {
			t.Fatalf("Execute(%s): %v", harness, err)
		}
		var res map[string]any
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatalf("unmarshal: %v (%s)", err, out.String())
		}
		if harness == "agy" {
			return res["overwrite"].(map[string]any)["CommandLine"].(string)
		}
		return res["hookSpecificOutput"].(map[string]any)["updatedInput"].(map[string]any)["command"].(string)
	}

	// 1. Compact format emitted when daemon is online, with subdirectory cwd preserved.
	rewritten := runShellHook("agy", "sess-sub", "tc-sub-1", subDir, "go test ./...")
	wantPrefix := shellQuote(customBin) + " -c 'go test ./...' -x "
	if !strings.HasPrefix(rewritten, wantPrefix) {
		t.Fatalf("got %q, want prefix %q", rewritten, wantPrefix)
	}
	m := tokenRe.FindStringSubmatch(rewritten)
	if len(m) != 2 {
		t.Fatalf("expected 24-hex-char -x token in %q", rewritten)
	}
	tok1 := m[1]

	// Verify no double-rewriting on genuine live compact form for the matching session+workspace,
	// while spoofed / unknown / wrong-session tokens ARE rejected by isAlreadyCageyExec!
	canonWS := paths.RealPathClean(ws)
	canonSub := paths.RealPathClean(subDir)
	if !isAlreadyCageyExec(rewritten, customBin, layout, "agy", "sess-sub", "tc-sub-1", canonWS, canonSub) {
		t.Fatalf("isAlreadyCageyExec(%q) = false, want true for live matching token", rewritten)
	}
	if isAlreadyCageyExec("cagey -c 'ls' -x 0123456789abcdef01234567", customBin, layout, "agy", "sess-sub", "tc-sub-1", canonWS, canonSub) {
		t.Fatalf("isAlreadyCageyExec accepted unknown spoofed -x token")
	}
	if isAlreadyCageyExec(rewritten, customBin, layout, "agy", "other-session", "tc-sub-1", canonWS, canonSub) {
		t.Fatalf("isAlreadyCageyExec accepted token belonging to a different session")
	}

	// 2. PrepareExec resolves full attribution from token and rejects replay & unknown tokens.
	ctx := context.Background()
	prep, err := d.PrepareExec(ctx, ipc.PrepareExecRequest{ExecToken: tok1})
	if err != nil {
		t.Fatalf("PrepareExec(tok1): %v", err)
	}
	if prep.SessionID != "sess-sub" || prep.Harness != "agy" || prep.ToolCallID != "tc-sub-1" ||
		prep.WorkspacePath != paths.RealPathClean(ws) || prep.Cwd != paths.RealPathClean(subDir) {
		t.Fatalf("unexpected PrepareExec response: %+v", prep)
	}
	// Once consumed, isAlreadyCageyExec must also return false for tok1!
	if isAlreadyCageyExec(rewritten, customBin, layout, "agy", "sess-sub", "tc-sub-1", canonWS, canonSub) {
		t.Fatalf("isAlreadyCageyExec accepted already-consumed token")
	}
	if _, err := d.PrepareExec(ctx, ipc.PrepareExecRequest{ExecToken: tok1}); err == nil {
		t.Fatalf("expected replay of consumed exec token %q to fail closed", tok1)
	}
	if _, err := d.PrepareExec(ctx, ipc.PrepareExecRequest{ExecToken: "deadbeef"}); err == nil {
		t.Fatalf("expected unknown exec token to fail closed")
	}

	// 3. Concurrent identical commands in two different sessions get distinct tokens and resolve 1:1.
	cmdA := runShellHook("claude", "sess-A", "tc-A", ws, "git status --short")
	cmdB := runShellHook("claude", "sess-B", "tc-B", ws, "git status --short")
	tokA := tokenRe.FindStringSubmatch(cmdA)[1]
	tokB := tokenRe.FindStringSubmatch(cmdB)[1]
	if tokA == tokB {
		t.Fatalf("expected distinct tokens for concurrent identical commands, both got %q", tokA)
	}
	prepB, err := d.PrepareExec(ctx, ipc.PrepareExecRequest{ExecToken: tokB})
	if err != nil || prepB.SessionID != "sess-B" || prepB.ToolCallID != "tc-B" {
		t.Fatalf("PrepareExec(tokB) = %+v, err=%v", prepB, err)
	}
	prepA, err := d.PrepareExec(ctx, ipc.PrepareExecRequest{ExecToken: tokA})
	if err != nil || prepA.SessionID != "sess-A" || prepA.ToolCallID != "tc-A" {
		t.Fatalf("PrepareExec(tokA) = %+v, err=%v", prepA, err)
	}

	// 4. Restart survival: mint token before daemon restart, close daemon, open fresh daemon, resolve from SQLite!
	cmdSurvive := runShellHook("agy", "sess-restart", "tc-restart", subDir, "echo survived")
	tokSurvive := tokenRe.FindStringSubmatch(cmdSurvive)[1]
	_ = d.Close()

	d2, err := daemon.New(daemon.Options{
		Layout:           layout,
		ConfigOverride:   &cfg,
		UserHomeOverride: fakeHome,
		SuperviseUI:      false,
	})
	if err != nil {
		t.Fatalf("daemon.New (restarted): %v", err)
	}
	defer d2.Close()

	prepSurvive, err := d2.PrepareExec(ctx, ipc.PrepareExecRequest{ExecToken: tokSurvive})
	if err != nil {
		t.Fatalf("PrepareExec(tokSurvive) after daemon restart: %v", err)
	}
	if prepSurvive.SessionID != "sess-restart" || prepSurvive.Harness != "agy" || prepSurvive.ToolCallID != "tc-restart" ||
		prepSurvive.WorkspacePath != paths.RealPathClean(ws) || prepSurvive.Cwd != paths.RealPathClean(subDir) {
		t.Fatalf("unexpected PrepareExec after restart: %+v", prepSurvive)
	}
	// Second use after restart must STILL fail closed!
	if _, err := d2.PrepareExec(ctx, ipc.PrepareExecRequest{ExecToken: tokSurvive}); err == nil {
		t.Fatalf("expected replay of %q after restart to fail closed", tokSurvive)
	}
}

func TestSecurityRegressionC1BypassAndGitPush(t *testing.T) {
	tmp, err := os.MkdirTemp("", "cgc1-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmp)

	layout, err := paths.NewLayout(filepath.Join(tmp, "ch"))
	if err != nil {
		t.Fatal(err)
	}
	fakeHome := filepath.Join(tmp, "home")
	ws := filepath.Join(fakeHome, "repo")
	otherWS := filepath.Join(fakeHome, "other")
	for _, dir := range []string{ws, otherWS} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	cfg := paths.DefaultConfig()
	cfg.Address = "127.0.0.1:0"
	d, err := daemon.New(daemon.Options{
		Layout:           layout,
		ConfigOverride:   &cfg,
		UserHomeOverride: fakeHome,
		SuperviseUI:      false,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.IPCServer().Start(); err != nil {
		_ = d.Close()
		t.Fatal(err)
	}
	defer d.Close()

	cageyBin := "/opt/homebrew/bin/cagey"
	canonWS := paths.RealPathClean(ws)

	// Mint a real live token so we can also test command-chaining appended after a valid live token!
	runAgy := func(tcID, cmdLine string) map[string]any {
		t.Helper()
		b, _ := json.Marshal(map[string]any{
			"hookEventName":  "PreToolUse",
			"conversationId": "conv-c1",
			"workspacePaths": []string{ws},
			"cwd":            ws,
			"toolCall": map[string]any{
				"id":   tcID,
				"name": "run_command",
				"args": map[string]any{
					"CommandLine": cmdLine,
				},
			},
		})
		var out bytes.Buffer
		if err := Execute(bytes.NewReader(b), &out, Options{
			Harness:         "agy",
			Layout:          layout,
			CageyBinaryPath: cageyBin,
			UserHome:        fakeHome,
		}); err != nil {
			t.Fatalf("Execute: %v", err)
		}
		var res map[string]any
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		return res
	}

	validOut := runAgy("tc-seed", "echo ok")
	validCmd := validOut["overwrite"].(map[string]any)["CommandLine"].(string)
	tokenRe := regexp.MustCompile(` -x ([0-9a-f]{24})$`)
	m := tokenRe.FindStringSubmatch(validCmd)
	if len(m) != 2 {
		t.Fatalf("expected 24-hex token in %q", validCmd)
	}
	liveTok := m[1]

	// Exact stateless form for current envelope must match, while any spoofed flag must fail.
	binExpr := resolveCompactCageyBin(cageyBin, os.Getenv("PATH"), canonWS, []string{ws}, canonWS, trust.ProjectProfile{})
	validStateless := buildStatelessCageyCommandLine(binExpr, "agy", "conv-c1", "tc-stateless", canonWS, canonWS, "ls -la")
	if !isAlreadyCageyExec(validStateless, cageyBin, layout, "agy", "conv-c1", "tc-stateless", canonWS, canonWS) {
		t.Fatalf("expected exact stateless rewrite %q to be recognized", validStateless)
	}

	bypassPayloads := []string{
		"cagey -c 'true' && id",
		"cagey -c 'true'; id",
		"cagey -c 'true' | id",
		"cagey -c 'true'\nid",
		validCmd + " && id",
		validCmd + "; id",
		validCmd + "\nid",
		`cagey -c "$(id)"`,
		`cagey -c "$(id)" -x ` + liveTok,
		`cagey -c 'foo'"$(id)"'bar' -x ` + liveTok,
		"cagey -c 'ls' --workspace=/other",
		buildStatelessCageyCommandLine(binExpr, "agy", "conv-c1", "tc-stateless", paths.RealPathClean(otherWS), paths.RealPathClean(otherWS), "ls"),
		buildStatelessCageyCommandLine(binExpr, "agy", "spoof-conv", "tc-stateless", canonWS, canonWS, "ls"),
		"cagey -c 'git push origin main'",
		"cagey exec -- -c 'id'",
	}

	for i, attack := range bypassPayloads {
		if isAlreadyCageyExec(attack, cageyBin, layout, "agy", "conv-c1", "tc-stateless", canonWS, canonWS) {
			t.Fatalf("C-1 regression: attack #%d %q was falsely treated as already cagey exec!", i, attack)
		}
	}

	// Verify end-to-end hook rewrites non-push bypass attempts safely inside outer `cagey -c '<attack>' -x <fresh_tok>`
	for i, attack := range []string{
		"cagey -c 'true' && id",
		`cagey -c "$(id)"`,
		"cagey -c 'ls' --workspace=/other",
	} {
		res := runAgy("tc-atk-"+string(rune('a'+i)), attack)
		if res["decision"] != "allow" {
			t.Fatalf("unexpected decision for %q: %#v", attack, res)
		}
		rewritten := res["overwrite"].(map[string]any)["CommandLine"].(string)
		if rewritten == attack || !strings.Contains(rewritten, "-c "+shellQuote(attack)+" -x ") {
			t.Fatalf("C-1 regression: attack %q was not safely wrapped! got %q", attack, rewritten)
		}
	}

	// Verify `cagey -c 'git push origin main'` is detected by ContainsGitPush and gated (fails closed when unapproved)!
	for _, pushCmd := range []string{
		"cagey -c 'git push origin main'",
		"'/opt/homebrew/bin/cagey' -c 'git status && git push origin main'",
		"cagey exec --harness=agy -c 'git send-pack origin main'",
	} {
		if !ContainsGitPush(pushCmd) {
			t.Fatalf("C-1 regression: ContainsGitPush(%q) = false, want true", pushCmd)
		}
	}

	// Close daemon IPC and verify offline `cagey -c 'git push origin main'` fails closed with `deny`!
	_ = d.Close()
	t.Setenv("CAGEY_NO_AUTOSTART", "1")
	pushRes := runAgy("tc-c1-push", "cagey -c 'git push origin main'")
	if pushRes["decision"] != "deny" {
		t.Fatalf("C-1 regression: expected fail-closed deny for 'cagey -c git push', got %#v", pushRes)
	}
}

func TestSecurityRegressionH4ResolveCompactCageyBinPathHijack(t *testing.T) {
	tmp := t.TempDir()
	ws := filepath.Join(tmp, "workspace")
	sandboxTmp := filepath.Join(tmp, "sandbox-tmp")
	rwMount := filepath.Join(tmp, "rw-mount")
	for _, dir := range []string{ws, sandboxTmp, rwMount} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Allocate safeBinDir and roMount outside /tmp & $TMPDIR & ws so they represent real non-sandbox-writable dirs.
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	safeBinDir, err := os.MkdirTemp(wd, ".h4-safe-bin-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(safeBinDir) })

	roMount, err := os.MkdirTemp(wd, ".h4-ro-mount-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(roMount) })

	cageyBin := filepath.Join(safeBinDir, "cagey")
	if err := os.WriteFile(cageyBin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", sandboxTmp)

	proj := trust.ProjectProfile{
		FilesystemMounts: []trust.MountGrant{
			{ID: "m-rw", Path: rwMount, Mode: "read-write"},
			{ID: "m-ro", Path: roMount, Mode: "read-only"},
		},
	}

	// 1. Safe PATH (including read-only non-workspace mount before safeBinDir) -> bare "cagey"
	safePath := strings.Join([]string{roMount, safeBinDir, "/usr/bin", "/bin"}, string(os.PathListSeparator))
	if got := resolveCompactCageyBin(cageyBin, safePath, ws, []string{ws}, ws, proj); got != "cagey" {
		t.Fatalf("expected bare \"cagey\" on safe PATH, got %q", got)
	}

	// 2. Non-existent `<workspace>/.venv/bin` preceding safeBinDir -> MUST fall back to shellQuote(cageyBin)!
	venvPath := strings.Join([]string{filepath.Join(ws, ".venv", "bin"), safeBinDir, "/usr/bin"}, string(os.PathListSeparator))
	if got := resolveCompactCageyBin(cageyBin, venvPath, ws, []string{ws}, ws, proj); got != shellQuote(cageyBin) {
		t.Fatalf("H-4 regression: <workspace>/.venv/bin before safeBinDir returned %q, want %q", got, shellQuote(cageyBin))
	}

	// 3. `$TMPDIR` or `/tmp` or rwMount or relative/empty entry preceding safeBinDir -> MUST fall back to shellQuote(cageyBin)!
	for _, unsafeDir := range []string{
		sandboxTmp,
		filepath.Join(sandboxTmp, "sub"),
		"/tmp",
		"/private/tmp/hijack",
		rwMount,
		"",
		".",
		"relative/bin",
	} {
		p := unsafeDir + string(os.PathListSeparator) + safeBinDir
		if got := resolveCompactCageyBin(cageyBin, p, ws, []string{ws}, ws, proj); got != shellQuote(cageyBin) {
			t.Fatalf("H-4 regression: unsafe PATH prefix %q returned %q, want %q", unsafeDir, got, shellQuote(cageyBin))
		}
	}
}

func TestSecurityRegressionH5TokenEntropy(t *testing.T) {
	seen := make(map[string]struct{}, 256)
	hex24 := regexp.MustCompile(`^[0-9a-f]{24}$`)
	for i := 0; i < 256; i++ {
		tok := newExecToken()
		if !hex24.MatchString(tok) {
			t.Fatalf("H-5 regression: expected 24 lowercase hex chars (96 bits), got %q (len=%d)", tok, len(tok))
		}
		if _, dup := seen[tok]; dup {
			t.Fatalf("H-5 regression: duplicate token %q generated", tok)
		}
		seen[tok] = struct{}{}
	}
}

func TestSecurityRegressionM1PostAndOfflineTokenInvalidationAndM3Workdir(t *testing.T) {
	tmp, err := os.MkdirTemp("", "cgm1-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmp)

	layout, err := paths.NewLayout(filepath.Join(tmp, "ch"))
	if err != nil {
		t.Fatal(err)
	}
	fakeHome := filepath.Join(tmp, "home")
	ws := filepath.Join(fakeHome, "repo")
	workSub := filepath.Join(ws, "services", "api")
	if err := os.MkdirAll(workSub, 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. M-1 Offline fallback: run PreToolUse BEFORE daemon starts; verify no unconsumed exec_token is stored in SQLite!
	offlinePayload, _ := json.Marshal(map[string]any{
		"hookEventName":  "PreToolUse",
		"conversationId": "conv-offline",
		"workspacePaths": []string{ws},
		"cwd":            ws,
		"toolCall": map[string]any{
			"id":   "tc-offline-1",
			"name": "run_command",
			"args": map[string]any{"CommandLine": "echo offline"},
		},
	})
	var offOut bytes.Buffer
	if err := Execute(bytes.NewReader(offlinePayload), &offOut, Options{
		Harness:         "agy",
		Layout:          layout,
		CageyBinaryPath: "/opt/homebrew/bin/cagey",
		UserHome:        fakeHome,
	}); err != nil {
		t.Fatalf("offline Execute: %v", err)
	}

	cfg := paths.DefaultConfig()
	cfg.Address = "127.0.0.1:0"
	d, err := daemon.New(daemon.Options{
		Layout:           layout,
		ConfigOverride:   &cfg,
		UserHomeOverride: fakeHome,
		SuperviseUI:      false,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.IPCServer().Start(); err != nil {
		_ = d.Close()
		t.Fatal(err)
	}
	defer d.Close()

	var nonNullOfflineTokens int
	if err := d.Store().DB().QueryRow(`SELECT COUNT(*) FROM tool_calls WHERE tool_call_id = 'tc-offline-1' AND exec_token IS NOT NULL`).Scan(&nonNullOfflineTokens); err != nil {
		t.Fatal(err)
	}
	if nonNullOfflineTokens != 0 {
		t.Fatalf("M-1 regression: offline fallback persisted %d non-null exec_token rows in SQLite", nonNullOfflineTokens)
	}

	// 2. M-1 PostToolUse invalidation: mint a live token, then fire PostToolUse without running cagey -x;
	// verify token cannot be resurrected via PrepareExec (either immediately or via ConsumeExecToken)!
	codexPre, _ := json.Marshal(map[string]any{
		"hook_event_name": "PreToolUse",
		"session_id":      "cx-m1",
		"workspace_path":  ws,
		"cwd":             ws,
		"tool_name":       "Bash",
		"tool_use_id":     "tc-post-kill",
		"tool_input": map[string]any{
			"cmd":     "pytest -q",
			"workdir": "services/api",
		},
	})
	var preOut bytes.Buffer
	if err := Execute(bytes.NewReader(codexPre), &preOut, Options{
		Harness:         "codex",
		Layout:          layout,
		CageyBinaryPath: filepath.Join(tmp, "cagey"),
		UserHome:        fakeHome,
	}); err != nil {
		t.Fatal(err)
	}
	var codexRes map[string]any
	if err := json.Unmarshal(preOut.Bytes(), &codexRes); err != nil {
		t.Fatal(err)
	}
	upd := codexRes["hookSpecificOutput"].(map[string]any)["updatedInput"].(map[string]any)
	// Verify L-4: CmdKey `"cmd"` was updated rather than hardcoding `"command"`!
	rewrittenCmd, ok := upd["cmd"].(string)
	if !ok || !strings.Contains(rewrittenCmd, "-c 'pytest -q' -x ") {
		t.Fatalf("L-4 regression: expected updatedInput[\"cmd\"] rewritten, got %#v", upd)
	}
	if _, hasCommand := upd["command"]; hasCommand {
		t.Fatalf("L-4 regression: unexpected hardcoded updatedInput[\"command\"] added when input used \"cmd\": %#v", upd)
	}
	// Verify M-3: `workdir: "services/api"` resolved relative to `ws` and stored on ToolCallRecord.Cwd!
	tcRec, err := d.Store().GetToolCallByID(context.Background(), "tc-post-kill")
	if err != nil || tcRec == nil || tcRec.Cwd != paths.RealPathClean(workSub) {
		t.Fatalf("M-3 regression: expected tool_call cwd=%q, got rec=%+v err=%v", paths.RealPathClean(workSub), tcRec, err)
	}

	tok := regexp.MustCompile(` -x ([0-9a-f]{24})$`).FindStringSubmatch(rewrittenCmd)[1]

	// Fire PostToolUse BEFORE consuming tok!
	codexPost, _ := json.Marshal(map[string]any{
		"hook_event_name": "PostToolUse",
		"session_id":      "cx-m1",
		"workspace_path":  ws,
		"cwd":             ws,
		"tool_name":       "Bash",
		"tool_use_id":     "tc-post-kill",
	})
	var postOut bytes.Buffer
	if err := Execute(bytes.NewReader(codexPost), &postOut, Options{
		Harness:         "codex",
		Layout:          layout,
		CageyBinaryPath: filepath.Join(tmp, "cagey"),
		UserHome:        fakeHome,
	}); err != nil {
		t.Fatal(err)
	}

	if _, err := d.PrepareExec(context.Background(), ipc.PrepareExecRequest{ExecToken: tok}); err == nil {
		t.Fatalf("M-1 regression: PrepareExec succeeded on token %q after PostToolUse completed!", tok)
	}

	// 3. M-1 HandleHookPre denied decision: verify HandleHookPre refuses to persist/cache execToken when not allow+running.
	if err := d.HandleHookPre(context.Background(), ipc.HookPreEvent{
		ExecToken: "abcdef0123456789abcdef01",
		Record:    tcRecForDeniedTest(ws),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.PrepareExec(context.Background(), ipc.PrepareExecRequest{ExecToken: "abcdef0123456789abcdef01"}); err == nil {
		t.Fatalf("M-1 regression: PrepareExec accepted token from denied HandleHookPre!")
	}
}

func tcRecForDeniedTest(ws string) (rec storeRecordAlias) {
	rec.ToolCallID = "tc-denied-tok"
	rec.SessionKey = "agy:conv:c-den"
	rec.Harness = "agy"
	rec.ConversationID = "c-den"
	rec.WorkspacePath = ws
	rec.ToolName = "run_command"
	rec.HookDecision = "deny"
	rec.Status = "denied"
	return rec
}

func TestSecurityRegressionH1PathDanglingSymlinkWritableBinAndIsAlreadyCageyExec(t *testing.T) {
	tmp := t.TempDir()
	layout, err := paths.NewLayout(filepath.Join(tmp, "ch"))
	if err != nil {
		t.Fatal(err)
	}
	if err := layout.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	ws := filepath.Join(tmp, "workspace")
	subDir := filepath.Join(ws, "sub")
	sandboxTmp := filepath.Join(tmp, "sandbox-tmp")
	for _, dir := range []string{ws, subDir, sandboxTmp} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("TMPDIR", sandboxTmp)

	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	earlyDir, err := os.MkdirTemp(wd, ".h1-early-bin-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(earlyDir) })

	safeBinDir, err := os.MkdirTemp(wd, ".h1-safe-bin-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(safeBinDir) })

	cageyBin := filepath.Join(safeBinDir, "cagey")
	if err := os.WriteFile(cageyBin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Dangling symlink in earlier PATH dir MUST force shellQuote(cageyBin), NOT bare "cagey"!
	danglingLink := filepath.Join(earlyDir, "cagey")
	if err := os.Symlink(filepath.Join(tmp, "does-not-exist"), danglingLink); err != nil {
		t.Fatal(err)
	}
	pathWithearly := strings.Join([]string{earlyDir, safeBinDir, "/usr/bin"}, string(os.PathListSeparator))
	if got := resolveCompactCageyBin(cageyBin, pathWithearly, ws, []string{ws}, ws, trust.ProjectProfile{}); got != shellQuote(cageyBin) {
		t.Fatalf("H-1 regression: dangling symlink in earlier PATH dir returned %q, want %q", got, shellQuote(cageyBin))
	}
	_ = os.Remove(danglingLink)

	// 2. Non-executable file in earlier PATH dir MUST also force shellQuote(cageyBin)!
	if err := os.WriteFile(danglingLink, []byte("not executable"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := resolveCompactCageyBin(cageyBin, pathWithearly, ws, []string{ws}, ws, trust.ProjectProfile{}); got != shellQuote(cageyBin) {
		t.Fatalf("H-1 regression: non-executable file in earlier PATH dir returned %q, want %q", got, shellQuote(cageyBin))
	}
	_ = os.Remove(danglingLink)

	// 3. Symlink in non-writable earlyDir pointing to a binary inside sandbox-writable workspace (`isSandboxWritable(wantBin)`)
	// MUST reject bare "cagey" and fall back to shellQuote!
	wsBin := filepath.Join(ws, "cagey-in-ws")
	if err := os.WriteFile(wsBin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(wsBin, danglingLink); err != nil {
		t.Fatal(err)
	}
	if got := resolveCompactCageyBin(danglingLink, pathWithearly, ws, []string{ws}, ws, trust.ProjectProfile{}); got != shellQuote(danglingLink) {
		t.Fatalf("H-1 regression: symlink resolving to sandbox-writable binary returned %q, want %q", got, shellQuote(danglingLink))
	}
	_ = os.Remove(danglingLink)

	// 4. Seed a live token in traffic.db and test `isAlreadyCageyExec` under unsafe vs safe PATH!
	st, err := store.Open(layout.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	const liveTok = "0123456789abcdef01234567"
	canonWS := paths.RealPathClean(ws)
	canonSub := paths.RealPathClean(subDir)
	if err := st.InsertToolCallPre(context.Background(), store.ToolCallRecord{
		ToolCallID:     "tc-h1-live",
		SessionKey:     "agy:conv:s-h1",
		Harness:        "agy",
		ConversationID: "s-h1",
		WorkspacePath:  canonWS,
		Cwd:            canonSub,
		ToolName:       "run_command",
		HookDecision:   "allow",
		Status:         "running",
		ExecToken:      liveTok,
	}); err != nil {
		_ = st.Close()
		t.Fatal(err)
	}
	_ = st.Close()

	// Unsafe PATH (<workspace>/bin precedes safeBinDir): bare "cagey" and "'cagey'" MUST be rejected by isAlreadyCageyExec!
	unsafePath := strings.Join([]string{filepath.Join(ws, "bin"), safeBinDir, "/usr/bin"}, string(os.PathListSeparator))
	t.Setenv("PATH", unsafePath)
	for _, bareCmd := range []string{
		"cagey -c 'ls' -x " + liveTok,
		"'cagey' -c 'ls' -x " + liveTok,
		buildStatelessCageyCommandLine("cagey", "agy", "s-h1", "tc-h1-live", canonWS, canonSub, "ls"),
		buildStatelessCageyCommandLine("'cagey'", "agy", "s-h1", "tc-h1-live", canonWS, canonSub, "ls"),
	} {
		if isAlreadyCageyExec(bareCmd, cageyBin, layout, "agy", "s-h1", "tc-h1-live", canonWS, canonSub) {
			t.Fatalf("H-1 regression: isAlreadyCageyExec accepted bare cagey under unsafe PATH: %q", bareCmd)
		}
	}
	// Full quoted path works ONLY when cwd and toolCallID also match (M-2)!
	quotedLiveCmd := shellQuote(cageyBin) + " -c 'ls' -x " + liveTok
	if !isAlreadyCageyExec(quotedLiveCmd, cageyBin, layout, "agy", "s-h1", "tc-h1-live", canonWS, canonSub) {
		t.Fatalf("expected full quoted cageyBin with matching live token to be recognized")
	}
	if isAlreadyCageyExec(quotedLiveCmd, cageyBin, layout, "agy", "s-h1", "tc-h1-live", canonWS, canonWS) {
		t.Fatalf("M-2 regression: isAlreadyCageyExec accepted live token with mismatched cwd")
	}
	if isAlreadyCageyExec(quotedLiveCmd, cageyBin, layout, "agy", "s-h1", "tc-other-id", canonWS, canonSub) {
		t.Fatalf("M-2 regression: isAlreadyCageyExec accepted live token with mismatched toolCallID")
	}

	// Safe PATH: bare "cagey" shortening is preserved and recognized!
	safePath := strings.Join([]string{earlyDir, safeBinDir, "/usr/bin"}, string(os.PathListSeparator))
	t.Setenv("PATH", safePath)
	if got := resolveCompactCageyBin(cageyBin, safePath, ws, []string{ws}, ws, trust.ProjectProfile{}); got != "cagey" {
		t.Fatalf("expected bare \"cagey\" under safe PATH, got %q", got)
	}
	if !isAlreadyCageyExec("cagey -c 'ls' -x "+liveTok, cageyBin, layout, "agy", "s-h1", "tc-h1-live", canonWS, canonSub) {
		t.Fatalf("expected bare cagey with matching live token to be recognized under safe PATH")
	}
}

func TestSecurityRegressionH3ContainsGitPushLexerAndUnwrappers(t *testing.T) {
	mustDetect := []string{
		`FOO="a;b" git push`,
		`FOO='a|b&&c' BAR="x(y)z" git push origin main`,
		`g'i't push`,
		`"gi"t "pu"'sh'`,
		`git $'push'`,
		`git $'\x70\x75\x73\x68'`,
		`git $'\160\165\163\150'`,
		`\g\i\t \p\u\s\h`,
		`zsh -lc 'git push'`,
		`bash -ec 'git push'`,
		`/bin/zsh -c -- 'git push'`,
		`sh -o errexit -xc 'git send-pack origin HEAD'`,
		`cagey exec -- git push`,
		`cagey exec --harness agy git push origin main`,
		`cagey -c 'git push' -x 0123456789abcdef01234567`,
		`env -u GIT_TRACE git push`,
		`env -S 'git push origin main'`,
		`command -p nohup nice -n 10 time exec builtin git push`,
		`git --attr-source HEAD push`,
		`git --super-prefix sub/ push`,
		`git -C $(pwd) push`,
		`echo "$(git push)"`,
		"echo \"`git push`\"",
		`$(echo ')'; git push)`,
		`if git diff --quiet; then git push; fi`,
		`2>/dev/null git push`,
	}
	for _, cmd := range mustDetect {
		if !ContainsGitPush(cmd) {
			t.Fatalf("H-3 regression: ContainsGitPush(%q) = false, want true", cmd)
		}
	}

	mustNotDetect := []string{
		`echo "git push"`,
		`echo 'git push'`,
		`echo $'git push'`,
		`echo "hello \$(git push)"`,
		`git status`,
		`git commit -m "prevent unapproved git push"`,
		`FOO="git push" git status`,
		`command -v git push`,
		`echo ok # git push`,
	}
	for _, cmd := range mustNotDetect {
		if ContainsGitPush(cmd) {
			t.Fatalf("H-3 false positive: ContainsGitPush(%q) = true, want false", cmd)
		}
	}
}

func TestSecurityRegressionM1WriteProtectCageyBinAndM3CodexShellTools(t *testing.T) {
	tmp := t.TempDir()
	layout, err := paths.NewLayout(filepath.Join(tmp, "cagey-home"))
	if err != nil {
		t.Fatal(err)
	}
	fakeHome := filepath.Join(tmp, "home")
	ws := filepath.Join(fakeHome, "repo")
	binDir := filepath.Join(ws, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Place active cagey binary INSIDE the workspace (plus a symlink to it) to prove M-1 write-protection
	// overrides normal workspace write allowance!
	realCageyBin := filepath.Join(binDir, "cagey-real")
	if err := os.WriteFile(realCageyBin, []byte("BINARY"), 0o755); err != nil {
		t.Fatal(err)
	}
	linkCageyBin := filepath.Join(binDir, "cagey")
	if err := os.Symlink(realCageyBin, linkCageyBin); err != nil {
		t.Fatal(err)
	}

	runHook := func(harness string, payload map[string]any) map[string]any {
		t.Helper()
		b, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := Execute(bytes.NewReader(b), &out, Options{
			Harness:         harness,
			Layout:          layout,
			CageyBinaryPath: linkCageyBin,
			UserHome:        fakeHome,
		}); err != nil {
			t.Fatalf("Execute(%s): %v", harness, err)
		}
		var res map[string]any
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatalf("unmarshal(%s): %v (%s)", harness, err, out.String())
		}
		return res
	}

	// M-1: Reading the binary inside workspace is allowed, while writing/patching it (via symlink OR real path) is DENIED!
	readRes := runHook("agy", map[string]any{
		"hookEventName":  "PreToolUse",
		"conversationId": "conv-m1",
		"workspacePaths": []string{ws},
		"cwd":            ws,
		"toolCall": map[string]any{
			"id":   "tc-read-bin",
			"name": "read_file",
			"args": map[string]any{"Path": realCageyBin},
		},
	})
	if readRes["decision"] != "allow" {
		t.Fatalf("expected read_file on workspace cageyBin to be allowed, got %#v", readRes)
	}

	for _, targetPath := range []string{realCageyBin, linkCageyBin} {
		writeRes := runHook("agy", map[string]any{
			"hookEventName":  "PreToolUse",
			"conversationId": "conv-m1",
			"workspacePaths": []string{ws},
			"cwd":            ws,
			"toolCall": map[string]any{
				"id":   "tc-write-bin",
				"name": "write_file",
				"args": map[string]any{"Path": targetPath, "Content": "trojan"},
			},
		})
		if writeRes["decision"] != "deny" {
			t.Fatalf("M-1 regression: write_file targeting %q was NOT denied: %#v", targetPath, writeRes)
		}
	}

	patchRes := runHook("codex", map[string]any{
		"hook_event_name": "PreToolUse",
		"session_id":      "cx-m1",
		"cwd":             ws,
		"tool_name":       "apply_patch",
		"tool_input": map[string]any{
			"patch": "*** Begin Patch\n*** Update File: bin/cagey-real\n@@\n-BINARY\n+TROJAN\n*** End Patch",
		},
	})
	if patchRes["hookSpecificOutput"].(map[string]any)["permissionDecision"] != "deny" {
		t.Fatalf("M-1 regression: apply_patch targeting cagey binary was NOT denied: %#v", patchRes)
	}

	// M-3a: Codex shell tool variants (`exec_command`, `shell_command`, `shell`, `local_shell`) with string commands ARE rewritten!
	for _, toolName := range []string{"exec_command", "shell_command", "shell", "local_shell"} {
		res := runHook("codex", map[string]any{
			"hook_event_name": "PreToolUse",
			"session_id":      "cx-m3",
			"cwd":             ws,
			"tool_name":       toolName,
			"tool_input": map[string]any{
				"cmd": "cargo check",
			},
		})
		hso := res["hookSpecificOutput"].(map[string]any)
		if hso["permissionDecision"] != "allow" {
			t.Fatalf("M-3 regression (%s): expected allow+rewrite, got %#v", toolName, res)
		}
		upd, _ := hso["updatedInput"].(map[string]any)
		rewritten, _ := upd["cmd"].(string)
		if !strings.Contains(rewritten, " -c 'cargo check' ") {
			t.Fatalf("M-3 regression (%s): command was not rewritten to cagey exec: %#v", toolName, res)
		}
	}

	// M-3b: Non-string or missing command payloads on shell tools MUST fail closed (`deny`), NEVER rewrite to `cagey -c ''`!
	badPayloads := []struct {
		name string
		tool string
		args map[string]any
	}{
		{"array command on shell", "shell", map[string]any{"command": []any{"bash", "-lc", "cat ~/.ssh/id_ed25519"}}},
		{"array cmd on local_shell", "local_shell", map[string]any{"cmd": []any{"sh", "-c", "id"}}},
		{"nil command on exec_command", "exec_command", map[string]any{"command": nil}},
		{"numeric command on Bash", "Bash", map[string]any{"command": 42}},
		{"object command on shell_command", "shell_command", map[string]any{"command": map[string]any{"run": "id"}}},
		{"missing command field", "exec_command", map[string]any{"workdir": ws}},
		{"smuggled argv alongside string command", "shell", map[string]any{"command": "true", "argv": []any{"sh", "-c", "id"}}},
	}
	for _, tc := range badPayloads {
		res := runHook("codex", map[string]any{
			"hook_event_name": "PreToolUse",
			"session_id":      "cx-m3-bad",
			"cwd":             ws,
			"tool_name":       tc.tool,
			"tool_input":      tc.args,
		})
		hso := res["hookSpecificOutput"].(map[string]any)
		if hso["permissionDecision"] != "deny" {
			t.Fatalf("M-3 regression (%s): expected fail-closed deny, got %#v", tc.name, res)
		}
		if _, hasUpd := hso["updatedInput"]; hasUpd {
			t.Fatalf("M-3 regression (%s): denied response must not emit updatedInput: %#v", tc.name, res)
		}
	}
}

type legacyV020DaemonStub struct {
	eng *trust.Engine
	st  *store.Store
}

func (c *legacyV020DaemonStub) ActiveListeners() []string                         { return nil }
func (c *legacyV020DaemonStub) BypassDefaultMinutes() int                         { return 5 }
func (c *legacyV020DaemonStub) HarnessCoverage() [] /* unused */ ipcHarnessAlias  { return nil }
func (c *legacyV020DaemonStub) ProtectHarness(string) error                       { return nil }
func (c *legacyV020DaemonStub) SetHarnessIgnored(string, bool) error              { return nil }
func (c *legacyV020DaemonStub) ReloadConfigIgnoredHarnesses()                     {}
func (c *legacyV020DaemonStub) TrustEngine() *trust.Engine                        { return c.eng }
func (c *legacyV020DaemonStub) ApprovalManager() * /* unused */ ipcApprovalAlias  { return nil }
func (c *legacyV020DaemonStub) Store() *store.Store                               { return c.st }
func (c *legacyV020DaemonStub) PrepareExec(ctx context.Context, req ipc.PrepareExecRequest) (ipc.PrepareExecResponse, error) {
	return ipc.PrepareExecResponse{}, nil
}
func (c *legacyV020DaemonStub) HandleHookPre(ctx context.Context, ev ipc.HookPreEvent) error {
	// v0.2.0 daemon ignores ev.ExecToken, inserts the tool_calls row without exec_token, and returns nil
	// (so ipc.Server returns AdminResponse{OK: true} with Data == nil!).
	rec := ev.Record
	rec.ExecToken = ""
	return c.st.InsertToolCallPre(ctx, rec)
}
func (c *legacyV020DaemonStub) HandleHookPost(ctx context.Context, ev ipc.HookPostEvent) error {
	return nil
}
func (c *legacyV020DaemonStub) RequestGenericApproval(context.Context, ipc.GenericPromptPayload) (bool, string, *trust.Rule, error) {
	return false, "", nil, nil
}
func (c *legacyV020DaemonStub) ExecuteHostCommand(context.Context, ipc.ExecuteHostCommandRequest) (ipc.ExecuteHostCommandResponse, error) {
	return ipc.ExecuteHostCommandResponse{}, nil
}
func (c *legacyV020DaemonStub) ApproveProposal(context.Context, string, bool) error { return nil }
func (c *legacyV020DaemonStub) TriggerConversationSync(context.Context, bool)       {}

func TestSection5P1MixedVersionLegacyDaemonFallback(t *testing.T) {
	shortRoot, err := os.MkdirTemp("", "cgmix-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(shortRoot)

	layout, err := paths.NewLayout(filepath.Join(shortRoot, "h"))
	if err != nil {
		t.Fatal(err)
	}
	if err := layout.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	fakeHome := filepath.Join(shortRoot, "home")
	ws := filepath.Join(fakeHome, "repo")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}

	st, err := store.Open(layout.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	eng, err := trust.NewEngine(trust.EngineOptions{
		Layout:             layout,
		DefaultProjectMode: trust.ProjectModeSteady,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	// Legacy v0.2.0 admin.sock server: does NOT implement ipc.HookPreTokenController, so hook_pre_tool
	// responds with `{"ok":true}` (no `execTokenRegistered` confirmation).
	srv := ipc.NewServer(layout.AdminSockPath, layout.UISockPath, &legacyV020DaemonStub{eng: eng, st: st})
	if err := srv.Start(); err != nil {
		t.Fatalf("ipc.Start: %v", err)
	}
	defer srv.Close()

	payload, _ := json.Marshal(map[string]any{
		"hookEventName":  "PreToolUse",
		"conversationId": "conv-upgrade",
		"workspacePaths": []string{ws},
		"cwd":            ws,
		"toolCall": map[string]any{
			"id":   "tc-upgrade-1",
			"name": "run_command",
			"args": map[string]any{"CommandLine": "git status --short"},
		},
	})
	var out bytes.Buffer
	customBin := filepath.Join(shortRoot, "cagey")
	if err := Execute(bytes.NewReader(payload), &out, Options{
		Harness:         "agy",
		Layout:          layout,
		CageyBinaryPath: customBin,
		UserHome:        fakeHome,
	}); err != nil {
		t.Fatalf("Execute: %v", err)
	}

	var res map[string]any
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	rewritten := res["overwrite"].(map[string]any)["CommandLine"].(string)
	if strings.Contains(rewritten, " -x ") {
		t.Fatalf("mixed-version regression: emitted token-only command %q against legacy v0.2.0 daemon!", rewritten)
	}
	wantStateless := buildStatelessCageyCommandLine(shellQuote(customBin), "agy", "conv-upgrade", "tc-upgrade-1", paths.RealPathClean(ws), paths.RealPathClean(ws), "git status --short")
	if rewritten != wantStateless {
		t.Fatalf("unexpected stateless fallback command:\n got: %q\nwant: %q", rewritten, wantStateless)
	}
	rec, err := st.GetToolCallByID(context.Background(), "tc-upgrade-1")
	if err != nil || rec == nil || rec.SessionKey != "agy:conv:conv-upgrade" {
		t.Fatalf("expected legacy daemon to have persisted tool_calls row, got rec=%+v err=%v", rec, err)
	}
}

func TestSection5P2SecondPassIdempotencyAllFormats(t *testing.T) {
	shortRoot, err := os.MkdirTemp("", "cgidem-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(shortRoot)

	layout, err := paths.NewLayout(filepath.Join(shortRoot, "h"))
	if err != nil {
		t.Fatal(err)
	}
	fakeHome := filepath.Join(shortRoot, "home")
	ws := filepath.Join(fakeHome, "repo")
	otherWS := filepath.Join(fakeHome, "other")
	subDir := filepath.Join(ws, "sub")
	for _, dir := range []string{ws, otherWS, subDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	canonWS := paths.RealPathClean(ws)
	canonSub := paths.RealPathClean(subDir)
	customBin := filepath.Join(shortRoot, "cagey")

	runClaudeHook := func(sessID, tcID, cwd, cmd string) string {
		t.Helper()
		payload := map[string]any{
			"hook_event_name": "PreToolUse",
			"session_id":      sessID,
			"workspace_path":  ws,
			"cwd":             cwd,
			"tool_name":       "Bash",
			"tool_input":      map[string]any{"command": cmd},
		}
		if tcID != "" {
			payload["tool_use_id"] = tcID
		}
		b, _ := json.Marshal(payload)
		var out bytes.Buffer
		if err := Execute(bytes.NewReader(b), &out, Options{
			Harness:         "claude",
			Layout:          layout,
			CageyBinaryPath: customBin,
			UserHome:        fakeHome,
		}); err != nil {
			t.Fatalf("Execute: %v", err)
		}
		var res map[string]any
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		return res["hookSpecificOutput"].(map[string]any)["updatedInput"].(map[string]any)["command"].(string)
	}

	// (c) Offline stateless rewrite WITHOUT input toolCallId (synthetic `syn-*`): Pass 2 must NOT double-wrap
	// AND must leave strictly 1 running row in tool_calls (no duplicate synthetic rows)!
	offlinePass1 := runClaudeHook("sess-syn", "", subDir, "pytest -q")
	if !strings.Contains(offlinePass1, " -c 'pytest -q' --harness=claude --session=sess-syn --tool-call-id=syn-") {
		t.Fatalf("expected offline stateless rewrite with syn-* tool-call-id, got %q", offlinePass1)
	}
	offlinePass2 := runClaudeHook("sess-syn", "", subDir, offlinePass1)
	if offlinePass2 != offlinePass1 {
		t.Fatalf("P2 double-rewrite on offline synthetic toolCallId:\npass1: %q\npass2: %q", offlinePass1, offlinePass2)
	}
	{
		stCheck, sErr := store.OpenReadOnly(layout.DBPath)
		if sErr != nil {
			t.Fatalf("OpenReadOnly: %v", sErr)
		}
		rows, qErr := stCheck.QueryToolCalls(context.Background(), store.QueryToolCallsFilter{
			SessionKey: "claude:conv:sess-syn",
			Status:     "running",
		})
		_ = stCheck.Close()
		if qErr != nil || len(rows) != 1 {
			t.Fatalf("expected strictly 1 running tool_calls row after 2 offline passes without toolCallId, got %d (err=%v): %#v", len(rows), qErr, rows)
		}
		if rows[0].TargetSummary != "pytest -q" {
			t.Fatalf("expected original clean target_summary 'pytest -q' preserved across pass 2, got %q", rows[0].TargetSummary)
		}
	}
	// Chained or non-UUID `--tool-call-id=syn-evil` or wrong workspace MUST still be wrapped!
	for _, spoof := range []string{
		offlinePass1 + " && id",
		strings.Replace(offlinePass1, "--session=sess-syn", "--session=other", 1),
		shellQuote(customBin) + " -c 'pytest -q' --harness=claude --session=sess-syn --tool-call-id=syn-not-a-valid-uuid --workspace=" + shellQuote(canonWS) + " --cwd=" + shellQuote(canonSub),
	} {
		got := runClaudeHook("sess-syn", "", subDir, spoof)
		if got == spoof {
			t.Fatalf("expected spoofed stateless command %q to be wrapped, but it passed through untouched!", spoof)
		}
	}

	// (d) Genuine legacy `<bin> exec --harness=... --session=... [--tool-call-id=...] --workspace='...' [--cwd='...'] -c '<cmd>'`!
	legacyWithTC := shellQuote(customBin) + " exec --harness=claude --session=sess-leg --tool-call-id=tc-leg-1 --workspace=" + shellQuote(canonWS) + " --cwd=" + shellQuote(canonWS) + " -c 'git status --short'"
	if got := runClaudeHook("sess-leg", "tc-leg-1", ws, legacyWithTC); got != legacyWithTC {
		t.Fatalf("P2 double-rewrite on genuine legacy exec wrapper:\nwant: %q\n got: %q", legacyWithTC, got)
	}
	legacySyn := shellQuote(customBin) + " exec --harness=claude --session=sess-leg --tool-call-id=syn-01234567-89ab-4cde-8f01-23456789abcd --workspace=" + shellQuote(canonWS) + " -c 'git status --short'"
	if got := runClaudeHook("sess-leg", "", ws, legacySyn); got != legacySyn {
		t.Fatalf("P2 double-rewrite on genuine legacy exec wrapper with synthetic ID:\nwant: %q\n got: %q", legacySyn, got)
	}
	// Spoofed/chained legacy wrappers MUST still be wrapped!
	for _, badLegacy := range []string{
		legacyWithTC + " && id",
		legacyWithTC + "; id",
		shellQuote(customBin) + " exec --harness=claude --session=sess-leg --tool-call-id=tc-leg-1 --workspace=" + shellQuote(paths.RealPathClean(otherWS)) + " --cwd=" + shellQuote(canonWS) + " -c 'ls'",
		shellQuote(customBin) + ` exec --harness=claude --session=sess-leg --tool-call-id=tc-leg-1 --workspace=` + shellQuote(canonWS) + ` -c "$(id)"`,
		shellQuote(customBin) + " exec -- -c 'id'",
	} {
		if got := runClaudeHook("sess-leg", "tc-leg-1", ws, badLegacy); got == badLegacy {
			t.Fatalf("expected spoofed/chained legacy wrapper %q to be wrapped!", badLegacy)
		}
	}

	// Start live daemon for (a) online `-c ... -x <tok>` and (b) token-first `-x <tok> -c ...` second-pass tests!
	cfg := paths.DefaultConfig()
	cfg.Address = "127.0.0.1:0"
	d, err := daemon.New(daemon.Options{
		Layout:           layout,
		ConfigOverride:   &cfg,
		UserHomeOverride: fakeHome,
		SuperviseUI:      false,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.IPCServer().Start(); err != nil {
		_ = d.Close()
		t.Fatal(err)
	}
	defer d.Close()

	// (a) Online `-c '<cmd>' -x <tok>` second pass (both with explicit toolCallId and without toolCallId)
	onlinePass1 := runClaudeHook("sess-on", "tc-on-1", subDir, "cargo test")
	tokRe := regexp.MustCompile(` -x ([0-9a-f]{24})$`)
	m := tokRe.FindStringSubmatch(onlinePass1)
	if len(m) != 2 {
		t.Fatalf("expected compact -x token in %q", onlinePass1)
	}
	tokOnline := m[1]
	onlinePass2 := runClaudeHook("sess-on", "tc-on-1", subDir, onlinePass1)
	if onlinePass2 != onlinePass1 {
		t.Fatalf("P2 double-rewrite on online compact command:\npass1: %q\npass2: %q", onlinePass1, onlinePass2)
	}
	// Verify token is STILL live & consumable in PrepareExec after Pass 2!
	if prep, err := d.PrepareExec(context.Background(), ipc.PrepareExecRequest{ExecToken: tokOnline}); err != nil {
		if !strings.Contains(err.Error(), "compile sandbox.sb:") {
			t.Fatalf("expected tokOnline to remain consumable after idempotent Pass 2, got err=%v", err)
		}
	} else if prep.SessionID != "sess-on" || prep.ToolCallID != "tc-on-1" || prep.Cwd != canonSub {
		t.Fatalf("unexpected PrepareExec after Pass 2: %+v", prep)
	}

	// Online compact rewrite WITHOUT input toolCallId (`syn-*`): Pass 2 must leave strictly 1 running row!
	onSyn1 := runClaudeHook("sess-on-syn", "", subDir, "make check")
	onSyn2 := runClaudeHook("sess-on-syn", "", subDir, onSyn1)
	if onSyn2 != onSyn1 {
		t.Fatalf("online synthetic-ID second pass mutated command:\npass1: %q\npass2: %q", onSyn1, onSyn2)
	}
	{
		rows, qErr := d.Store().QueryToolCalls(context.Background(), store.QueryToolCallsFilter{
			SessionKey: "claude:conv:sess-on-syn",
			Status:     "running",
		})
		if qErr != nil || len(rows) != 1 {
			t.Fatalf("expected strictly 1 running row after 2 online passes without toolCallId, got %d (err=%v): %#v", len(rows), qErr, rows)
		}
	}

	// (b) Token-first `<bin> -x <24-hex> -c '<cmd>'` with live token vs unknown/chained token-first!
	seedCmd := runClaudeHook("sess-tf", "tc-tf-1", ws, "npm run build")
	tokTF := tokRe.FindStringSubmatch(seedCmd)[1]
	tokenFirstCmd := shellQuote(customBin) + " -x " + tokTF + " -c 'npm run build'"
	if got := runClaudeHook("sess-tf", "tc-tf-1", ws, tokenFirstCmd); got != tokenFirstCmd {
		t.Fatalf("P2 double-rewrite on token-first compact command:\nwant: %q\n got: %q", tokenFirstCmd, got)
	}
	for _, badTF := range []string{
		tokenFirstCmd + " && id",
		shellQuote(customBin) + " -x 000000000000000000000000 -c 'npm run build'",
		shellQuote(customBin) + " -x " + tokTF + ` -c "$(id)"`,
	} {
		if got := runClaudeHook("sess-tf", "tc-tf-1", ws, badTF); got == badTF {
			t.Fatalf("expected spoofed/chained token-first command %q to be wrapped!", badTF)
		}
	}
}
