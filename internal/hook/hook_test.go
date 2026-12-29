package hook

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bgeesaman/cagey/internal/paths"
	"github.com/bgeesaman/cagey/internal/trust"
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
	if ow["BypassSandbox"] != false || !strings.Contains(ow["CommandLine"].(string), "'/opt/homebrew/bin/cagey' exec --harness=agy --session=conv-1") {
		t.Fatalf("unexpected agy overwrite: %#v", ow)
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
	if upd["description"] != "Run unit tests" || upd["run_in_background"] != true || !strings.Contains(upd["command"].(string), "exec --harness=claude") {
		t.Fatalf("claude updatedInput lost sibling fields or missing cagey exec: %#v", upd)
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
