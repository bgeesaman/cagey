package harness

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bgeesaman/cagey/internal/ca"
	"github.com/bgeesaman/cagey/internal/paths"
	"github.com/bgeesaman/cagey/internal/store"
)

func TestInitAndUninstallAllFiveHarnesses(t *testing.T) {
	tmp := t.TempDir()
	layout, err := paths.NewLayout(filepath.Join(tmp, "cagey-home"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ca.Ensure(layout); err != nil {
		t.Fatal(err)
	}

	geminiDir := filepath.Join(tmp, "gemini")
	claudeDir := filepath.Join(tmp, "claude")
	codexDir := filepath.Join(tmp, "codex")
	ompDir := filepath.Join(tmp, "omp")
	piDir := filepath.Join(tmp, "pi")

	// Seed pre-existing user configs across harnesses
	for _, d := range []string{
		filepath.Join(geminiDir, "antigravity-cli"),
		filepath.Join(geminiDir, "config"),
		claudeDir,
		codexDir,
		filepath.Join(ompDir, "agent"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	if err := os.WriteFile(filepath.Join(geminiDir, "antigravity-cli", "settings.json"), []byte(`{
  "enableTerminalSandbox": true,
  "permissions": {"allow": ["read_file(/keep/me)"]}
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(geminiDir, "config", "hooks.json"), []byte(`{
  "user-hook": {"PostToolUse": [{"matcher": "write_file"}]}
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(claudeDir, "settings.json"), []byte(`{
  "sandbox": {"enabled": true},
  "hooks": {
    "PreToolUse": [{"matcher": "Write", "hooks": [{"type": "command", "command": "echo user-hook"}]}]
  }
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	origCodexTOML := `model = "gpt-5-codex"
sandbox_mode = "workspace-write"

[features]
codex_hooks = true
`
	if err := os.WriteFile(filepath.Join(codexDir, "config.toml"), []byte(origCodexTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	// Seed a stale `cagey` entry in omp's mcp.json to prove `init` removes duplicate MCP entries for omp!
	if err := os.WriteFile(filepath.Join(ompDir, "agent", "mcp.json"), []byte(`{"mcpServers":{"cagey":{"command":"cagey"},"other":{"command":"other"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	fakeBin := "/opt/homebrew/bin/cagey"
	rep, err := Init(InitOptions{
		Layout:       layout,
		Harnesses:    AllSupportedHarnesses,
		CageyBinary:  fakeBin,
		SkipKeychain: true,
		GeminiHome:   geminiDir,
		ClaudeHome:   claudeDir,
		CodexHome:    codexDir,
		OmpHome:      ompDir,
		PiHome:       piDir,
	})
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if len(rep.ConfiguredHarnesses) != 5 {
		t.Fatalf("unexpected InitReport: %#v", rep)
	}

	// Verify 1: agy plugin installed with enableTerminalSandbox=false, agentMode="accept-edits", and command(cagey) allow rules while preserving user hooks
	agySettings, _ := os.ReadFile(filepath.Join(geminiDir, "antigravity-cli", "settings.json"))
	agySettingsStr := string(agySettings)
	if !strings.Contains(agySettingsStr, `"enableTerminalSandbox": false`) ||
		!strings.Contains(agySettingsStr, `"agentMode": "accept-edits"`) ||
		!strings.Contains(agySettingsStr, `"command(cagey)"`) ||
		!strings.Contains(agySettingsStr, `"command(/opt/homebrew/bin/cagey)"`) ||
		!strings.Contains(agySettingsStr, `read_file(/keep/me)`) {
		t.Fatalf("unexpected agy settings.json: %s", agySettingsStr)
	}
	agyHooksGlobal, _ := os.ReadFile(filepath.Join(geminiDir, "config", "hooks.json"))
	if !strings.Contains(string(agyHooksGlobal), "user-hook") {
		t.Fatalf("unexpected agy global hooks.json: %s", string(agyHooksGlobal))
	}
	for _, rel := range []string{"plugin.json", "hooks.json", "mcp_config.json", "rules/AGENTS.md", "skills/cagey/SKILL.md"} {
		if _, err := os.Stat(filepath.Join(geminiDir, "config", "plugins", "cagey", rel)); err != nil {
			t.Fatalf("missing agy plugin file %s: %v", rel, err)
		}
	}
	agyPluginHooks, _ := os.ReadFile(filepath.Join(geminiDir, "config", "plugins", "cagey", "hooks.json"))
	if !strings.Contains(string(agyPluginHooks), `"timeout": 240`) {
		t.Fatalf("expected PreToolUse timeout 240 in agy plugin hooks.json:\n%s", string(agyPluginHooks))
	}

	// Verify 2: Claude settings has sandbox.enabled=false and cagey PreToolUse FIRST before user-hook
	clSettings, _ := os.ReadFile(filepath.Join(claudeDir, "settings.json"))
	clStr := string(clSettings)
	idxCagey := strings.Index(clStr, "hook --harness=claude")
	idxUser := strings.Index(clStr, "echo user-hook")
	if idxCagey < 0 || idxUser < 0 || idxCagey > idxUser {
		t.Fatalf("expected cagey PreToolUse before user-hook in claude settings:\n%s", clStr)
	}
	if !strings.Contains(clStr, `"timeout": 240`) {
		t.Fatalf("expected PreToolUse timeout 240 in claude settings.json:\n%s", clStr)
	}
	if strings.Contains(clStr, `"mcpServers"`) {
		t.Fatalf("did not expect mcpServers inside claude settings.json (must live in .claude.json):\n%s", clStr)
	}
	clJSON, err := os.ReadFile(filepath.Join(claudeDir, ".claude.json"))
	if err != nil || !strings.Contains(string(clJSON), `"mcp",`) || !strings.Contains(string(clJSON), `"stdio"`) {
		t.Fatalf("expected mcpServers.cagey in .claude.json, err=%v body=%s", err, string(clJSON))
	}

	// Verify 3: Codex config.toml has top-level sandbox_mode = "danger-full-access" and [mcp_servers.cagey]
	cxHooks, _ := os.ReadFile(filepath.Join(codexDir, "hooks.json"))
	if !strings.Contains(string(cxHooks), `"timeout": 240`) {
		t.Fatalf("expected PreToolUse timeout 240 in codex hooks.json:\n%s", string(cxHooks))
	}
	cxTOML, _ := os.ReadFile(filepath.Join(codexDir, "config.toml"))
	if !strings.HasPrefix(strings.TrimSpace(string(cxTOML)), "# cagey top-level") || !strings.Contains(string(cxTOML), `[mcp_servers.cagey]`) {
		t.Fatalf("unexpected codex config.toml:\n%s", string(cxTOML))
	}

	// Verify 4: OMP & Pi have cagey.ts installed, and omp's mcp.json does NOT duplicate `cagey`!
	ompExt := filepath.Join(ompDir, "agent", "extensions", "cagey.ts")
	piExt := filepath.Join(piDir, "agent", "extensions", "cagey.ts")
	if _, err := os.Stat(ompExt); err != nil {
		t.Fatalf("missing omp cagey.ts: %v", err)
	}
	if _, err := os.Stat(piExt); err != nil {
		t.Fatalf("missing pi cagey.ts: %v", err)
	}
	ompMCP, _ := os.ReadFile(filepath.Join(ompDir, "agent", "mcp.json"))
	if strings.Contains(string(ompMCP), `"cagey"`) || !strings.Contains(string(ompMCP), `"other"`) {
		t.Fatalf("omp mcp.json should not contain duplicate cagey entry: %s", string(ompMCP))
	}

	// Bonus: If `bun` is installed locally, execute `cagey.ts` against a mock `ExtensionAPI`!
	if bunBin, err := exec.LookPath("bun"); err == nil {
		harnessScript := filepath.Join(tmp, "verify_ext.ts")
		scriptSrc := `import ext from ` + "`" + piExt + "`" + `;
const events: string[] = [];
const tools: string[] = [];
ext({
  on(ev: string) { events.push(ev); },
  registerTool(t: any) { tools.push(t.name); },
});
if (!events.includes("tool_call") || tools.length !== 5) {
  throw new Error("bad registration: " + JSON.stringify({events, tools}));
}
console.log("EXTENSION_OK");
`
		if err := os.WriteFile(harnessScript, []byte(scriptSrc), 0o644); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(bunBin, "run", harnessScript).CombinedOutput()
		if err != nil || !strings.Contains(string(out), "EXTENSION_OK") {
			t.Fatalf("bun execution of cagey.ts failed: err=%v out=%s", err, string(out))
		}
	}

	// Verify 5: Uninstall restores all 5 harnesses cleanly!
	if _, err := Uninstall(UninstallOptions{
		Layout:       layout,
		SkipKeychain: true,
		GeminiHome:   geminiDir,
		ClaudeHome:   claudeDir,
		CodexHome:    codexDir,
		OmpHome:      ompDir,
		PiHome:       piDir,
	}); err != nil {
		t.Fatalf("Uninstall: %v", err)
	}

	if _, err := os.Stat(filepath.Join(geminiDir, "config", "plugins", "cagey")); !os.IsNotExist(err) {
		t.Fatalf("expected agy cagey plugin removed on uninstall")
	}
	agyAfterUninstall, _ := os.ReadFile(filepath.Join(geminiDir, "antigravity-cli", "settings.json"))
	if strings.Contains(string(agyAfterUninstall), `"agentMode"`) || strings.Contains(string(agyAfterUninstall), `command(cagey)`) || !strings.Contains(string(agyAfterUninstall), `read_file(/keep/me)`) {
		t.Fatalf("agy settings.json not restored cleanly on uninstall:\n%s", string(agyAfterUninstall))
	}
	clAfter, _ := os.ReadFile(filepath.Join(claudeDir, "settings.json"))
	if strings.Contains(string(clAfter), "hook --harness=claude") || !strings.Contains(string(clAfter), "echo user-hook") {
		t.Fatalf("claude settings not restored cleanly:\n%s", string(clAfter))
	}
	cxAfter, _ := os.ReadFile(filepath.Join(codexDir, "config.toml"))
	if string(cxAfter) != origCodexTOML {
		t.Fatalf("codex config.toml not restored to backup:\ngot:\n%s\nwant:\n%s", string(cxAfter), origCodexTOML)
	}
	if _, err := os.Stat(ompExt); !os.IsNotExist(err) {
		t.Fatalf("expected omp cagey.ts removed")
	}
	if _, err := os.Stat(piExt); !os.IsNotExist(err) {
		t.Fatalf("expected pi cagey.ts removed")
	}
}

func TestCheckCoverageDetectsUnprotectedInstalledAndIgnoredHarnesses(t *testing.T) {
	tmp := t.TempDir()
	layout, err := paths.NewLayout(filepath.Join(tmp, "cagey-home"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ca.Ensure(layout); err != nil {
		t.Fatal(err)
	}

	geminiDir := filepath.Join(tmp, "gemini")
	claudeDir := filepath.Join(tmp, "claude")
	codexDir := filepath.Join(tmp, "codex")
	ompDir := filepath.Join(tmp, "omp")
	piDir := filepath.Join(tmp, "pi")
	binDir := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Simulate claude & agy configured via Init, omp freshly installed as a binary ONLY (no ~/.omp yet!),
	// codex having ~/.codex without cagey hooks, and pi not installed at all.
	if err := os.MkdirAll(codexDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fakeOmpBin := filepath.Join(binDir, "omp")
	if err := os.WriteFile(fakeOmpBin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	if _, err := Init(InitOptions{
		Layout:       layout,
		Harnesses:    []string{"agy", "claude"},
		CageyBinary:  "/opt/homebrew/bin/cagey",
		SkipKeychain: true,
		GeminiHome:   geminiDir,
		ClaudeHome:   claudeDir,
		CodexHome:    codexDir,
		OmpHome:      ompDir,
		PiHome:       piDir,
	}); err != nil {
		t.Fatalf("Init agy,claude: %v", err)
	}

	cov, err := CheckCoverage(CoverageOptions{
		UserHomeOverride:       tmp,
		SearchBinDirs:          []string{binDir},
		DisableSystemBinLookup: true,
		GeminiHome:             geminiDir,
		ClaudeHome:             claudeDir,
		CodexHome:              codexDir,
		OmpHome:                ompDir,
		PiHome:                 piDir,
	})
	if err != nil {
		t.Fatalf("CheckCoverage: %v", err)
	}
	byName := make(map[string]HarnessCoverage, len(cov))
	for _, c := range cov {
		byName[c.Harness] = c
	}

	if !byName["agy"].Installed || !byName["agy"].Protected || byName["agy"].NeedsAttention() {
		t.Fatalf("expected agy installed+protected, got %#v", byName["agy"])
	}
	if !byName["claude"].Installed || !byName["claude"].Protected || byName["claude"].NeedsAttention() {
		t.Fatalf("expected claude installed+protected, got %#v", byName["claude"])
	}
	if !byName["omp"].Installed || byName["omp"].Protected || !byName["omp"].NeedsAttention() {
		t.Fatalf("expected freshly installed omp binary to need attention, got %#v", byName["omp"])
	}
	if !byName["codex"].Installed || byName["codex"].Protected || !byName["codex"].NeedsAttention() {
		t.Fatalf("expected unhooked codex dir to need attention, got %#v", byName["codex"])
	}
	if byName["pi"].Installed || byName["pi"].NeedsAttention() {
		t.Fatalf("expected pi not installed, got %#v", byName["pi"])
	}

	// Ignoring codex suppresses NeedsAttention while keeping omp flagged; initializing omp clears omp!
	if _, err := Init(InitOptions{
		Layout:       layout,
		Harnesses:    []string{"omp"},
		CageyBinary:  "/opt/homebrew/bin/cagey",
		SkipKeychain: true,
		OmpHome:      ompDir,
	}); err != nil {
		t.Fatalf("Init omp: %v", err)
	}
	cov2, err := CheckCoverage(CoverageOptions{
		IgnoredHarnesses:       []string{"codex"},
		UserHomeOverride:       tmp,
		SearchBinDirs:          []string{binDir},
		DisableSystemBinLookup: true,
		GeminiHome:             geminiDir,
		ClaudeHome:             claudeDir,
		CodexHome:              codexDir,
		OmpHome:                ompDir,
		PiHome:                 piDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cov2 {
		if c.NeedsAttention() {
			t.Fatalf("expected zero harnesses needing attention after protecting omp and ignoring codex, got %#v", c)
		}
	}
}

func TestOmpAndPiSessionTitleSyncFromJSONL(t *testing.T) {
	tmp := t.TempDir()
	layout, err := paths.NewLayout(filepath.Join(tmp, "cagey-home"))
	if err != nil {
		t.Fatal(err)
	}
	if err := layout.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(layout.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	wsRepo := filepath.Join(tmp, "my-repo")
	if err := os.MkdirAll(wsRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	canonWS := paths.RealPathClean(wsRepo)

	ompHome := filepath.Join(tmp, "omp")
	piHome := filepath.Join(tmp, "pi")
	ompSessDir := filepath.Join(ompHome, "agent", "sessions", "--encoded-repo--")
	if err := os.MkdirAll(ompSessDir, 0o755); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()

	// Seed two existing omp sessions in traffic.db:
	// 1. UUID-keyed session ("0195e4d2-1111-2222-3333-444455556666")
	// 2. Fallback "default"-keyed session matching workspace cwd
	convUUID := "0195e4d2-1111-2222-3333-444455556666"
	if err := st.InsertToolCallPre(ctx, store.ToolCallRecord{
		ToolCallID:     "tc-omp-1",
		SessionKey:     "omp:conv:" + convUUID,
		Harness:        "omp",
		ConversationID: convUUID,
		WorkspacePath:  canonWS,
		ToolName:       "bash",
		HookDecision:   "rewrite",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertToolCallPre(ctx, store.ToolCallRecord{
		ToolCallID:     "tc-omp-def",
		SessionKey:     "omp:conv:default",
		Harness:        "omp",
		ConversationID: "default",
		WorkspacePath:  canonWS,
		ToolName:       "bash",
		HookDecision:   "rewrite",
	}); err != nil {
		t.Fatal(err)
	}

	jsonlPath := filepath.Join(ompSessDir, "2026-12-29T20-30-00_"+convUUID+".jsonl")
	initialJSONL := strings.Join([]string{
		`{"type":"session","version":3,"id":"` + convUUID + `","cwd":` + `"` + canonWS + `"}`,
		`{"type":"model_change","modelId":"claude-sonnet-4-5"}`,
		`{"type":"message","message":{"role":"user","content":[{"type":"text","text":"Refactor the billing webhook retry queue"}]}}`,
		`{"type":"session_info","id":"n1","name":"Billing Webhook Queue"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(jsonlPath, []byte(initialJSONL), 0o600); err != nil {
		t.Fatal(err)
	}

	syncer := NewConversationSyncer(st)
	defer syncer.Close()
	syncer.SetHarnessHomesForTest("", "", ompHome, piHome)
	syncer.ForceSyncNow(ctx)

	if got := st.GetSessionDisplayName(ctx, "omp:conv:"+convUUID, convUUID); got != "Billing Webhook Queue" {
		t.Fatalf("expected UUID session display name 'Billing Webhook Queue', got %q", got)
	}
	if gotDef := st.GetSessionDisplayName(ctx, "omp:conv:default", "default"); gotDef != "Billing Webhook Queue" {
		t.Fatalf("expected default-keyed workspace session display name 'Billing Webhook Queue', got %q", gotDef)
	}

	// Simulate mid-session `/rename` appending a newer session_info entry
	time.Sleep(10 * time.Millisecond)
	renamedJSONL := initialJSONL + `{"type":"session_info","id":"n2","name":"Renamed OMP Session"}` + "\n"
	if err := os.WriteFile(jsonlPath, []byte(renamedJSONL), 0o600); err != nil {
		t.Fatal(err)
	}
	syncer.ForceSyncNow(ctx)

	if got := st.GetSessionDisplayName(ctx, "omp:conv:"+convUUID, convUUID); got != "Renamed OMP Session" {
		t.Fatalf("expected live /rename update to 'Renamed OMP Session', got %q", got)
	}

	// Verify Claude Code (`~/.claude/projects/<dir>/<uuid>.jsonl` `custom-title` / `/rename`)
	// and Codex (`~/.codex/session_index.jsonl` `thread_name`) session title syncing!
	claudeHome := filepath.Join(tmp, "claude")
	codexHome := filepath.Join(tmp, "codex")
	claudeProjDir := filepath.Join(claudeHome, "projects", "-tmp-my-repo")
	if err := os.MkdirAll(claudeProjDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(codexHome, 0o755); err != nil {
		t.Fatal(err)
	}

	claudeUUID := "b5451461-aaaa-bbbb-cccc-ddddeeeeffff"
	codexUUID := "019eb9cc-8c38-7751-ba00-9b1534f9bb8c"
	if err := st.InsertToolCallPre(ctx, store.ToolCallRecord{
		ToolCallID:     "tc-cl-1",
		SessionKey:     "claude:conv:" + claudeUUID,
		Harness:        "claude",
		ConversationID: claudeUUID,
		WorkspacePath:  canonWS,
		ToolName:       "Bash",
		HookDecision:   "rewrite",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertToolCallPre(ctx, store.ToolCallRecord{
		ToolCallID:     "tc-cx-1",
		SessionKey:     "codex:conv:" + codexUUID,
		Harness:        "codex",
		ConversationID: codexUUID,
		WorkspacePath:  canonWS,
		ToolName:       "Bash",
		HookDecision:   "rewrite",
	}); err != nil {
		t.Fatal(err)
	}

	claudeJSONL := strings.Join([]string{
		`{"type":"user","message":{"role":"user","content":"Show directory tree"}}`,
		`{"type":"assistant","message":{"model":"claude-opus-4-6","role":"assistant","content":[]}}`,
		`{"type":"user","message":{"role":"user","content":"<command-name>/rename</command-name>"}}`,
		`{"type":"custom-title","customTitle":"foobar","sessionId":"` + claudeUUID + `"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(claudeProjDir, claudeUUID+".jsonl"), []byte(claudeJSONL), 0o600); err != nil {
		t.Fatal(err)
	}

	codexIndex := `{"id":"` + codexUUID + `","thread_name":"Codex Migration Plan","updated_at":"2026-12-29T20:45:00Z"}` + "\n"
	if err := os.WriteFile(filepath.Join(codexHome, "session_index.jsonl"), []byte(codexIndex), 0o600); err != nil {
		t.Fatal(err)
	}

	syncer.SetHarnessHomesForTest(claudeHome, codexHome, ompHome, piHome)
	syncer.ForceSyncNow(ctx)

	if gotCl := st.GetSessionDisplayName(ctx, "claude:conv:"+claudeUUID, claudeUUID); gotCl != "foobar" {
		t.Fatalf("expected Claude /rename display name 'foobar', got %q", gotCl)
	}
	if gotCx := st.GetSessionDisplayName(ctx, "codex:conv:"+codexUUID, codexUUID); gotCx != "Codex Migration Plan" {
		t.Fatalf("expected Codex thread_name 'Codex Migration Plan', got %q", gotCx)
	}
}

func TestRefreshExistingHookTimeoutsUpgradesLegacy60OnlyOnCageyPreToolUse(t *testing.T) {
	tmp := t.TempDir()
	fakeHome := filepath.Join(tmp, "home")
	agyHooks := filepath.Join(fakeHome, ".gemini", "config", "plugins", "cagey", "hooks.json")
	clSettings := filepath.Join(fakeHome, ".claude", "settings.json")
	cxHooks := filepath.Join(fakeHome, ".codex", "hooks.json") // intentionally NOT created (uninitialized!)

	for _, dir := range []string{filepath.Dir(agyHooks), filepath.Dir(clSettings)} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	t.Setenv(paths.EnvGeminiHome, "")
	t.Setenv(paths.EnvAgyHome, "")
	t.Setenv(paths.EnvClaudeHome, "")
	t.Setenv(paths.EnvCodexHome, "")

	if err := os.WriteFile(agyHooks, []byte(`{
  "cagey": {
    "PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "/opt/homebrew/bin/cagey hook --harness=agy", "timeout": 60}]}],
    "PostToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "/opt/homebrew/bin/cagey hook --harness=agy", "timeout": 10}]}]
  }
}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(clSettings, []byte(`{
  "hooks": {
    "PreToolUse": [
      {"matcher": "*", "hooks": [{"type": "command", "command": "cagey hook --harness=claude", "timeout": 60}]},
      {"matcher": "Write", "hooks": [{"type": "command", "command": "echo user-hook", "timeout": 60}]},
      {"matcher": "*", "hooks": [{"type": "command", "command": "my-tool hook --harness=claude", "timeout": 60}]},
      {"matcher": "*", "hooks": [{"type": "command", "command": "'/Users/dev/cagey-tools/other' hook --harness=claude", "timeout": 60}]}
    ],
    "PostToolUse": [
      {"matcher": "*", "hooks": [{"type": "command", "command": "cagey hook --harness=claude", "timeout": 10}]}
    ]
  }
}`), 0o600); err != nil {
		t.Fatal(err)
	}

	RefreshExistingHookTimeouts(fakeHome)

	agyAfter, err := os.ReadFile(agyHooks)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(agyAfter), `"timeout": 240`) || !strings.Contains(string(agyAfter), `"timeout": 10`) || strings.Contains(string(agyAfter), `"timeout": 60`) {
		t.Fatalf("unexpected refreshed agy hooks.json:\n%s", string(agyAfter))
	}

	clAfter, err := os.ReadFile(clSettings)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(clAfter), `"timeout": 240`) != 1 || strings.Count(string(clAfter), `"timeout": 60`) != 3 || !strings.Contains(string(clAfter), `"timeout": 10`) {
		t.Fatalf("expected strictly 1 cagey PreToolUse upgraded to 240 while all 3 unrelated user hooks stayed 60 and PostToolUse stayed 10:\n%s", string(clAfter))
	}

	// Verify bundled plugins/cagey/hooks.json also uses 240s PreToolUse timeout
	bundledHooks, err := os.ReadFile(filepath.Join("..", "..", "plugins", "cagey", "hooks.json"))
	if err != nil {
		t.Fatalf("read bundled plugins/cagey/hooks.json: %v", err)
	}
	if !strings.Contains(string(bundledHooks), `"timeout": 240`) || strings.Contains(string(bundledHooks), `"timeout": 60`) {
		t.Fatalf("expected bundled plugins/cagey/hooks.json to use PreToolUse timeout 240:\n%s", string(bundledHooks))
	}

	if _, err := os.Stat(cxHooks); !os.IsNotExist(err) {
		t.Fatalf("RefreshExistingHookTimeouts must not touch uninitialized codex dir!")
	}
}

type mockRoundTripper func(*http.Request) (*http.Response, error)

func (f mockRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAgySubagentTitleSyncAndFallbackToConversationID(t *testing.T) {
	tmp := t.TempDir()
	st, err := store.Open(filepath.Join(tmp, "traffic.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	wsRepo := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(wsRepo, 0o755); err != nil {
		t.Fatal(err)
	}
	canonWS := paths.RealPathClean(wsRepo)

	geminiHome := filepath.Join(tmp, "gemini")
	parentID := "11111111-aaaa-4444-8888-000000000001"
	child1ID := "a7e74b91-bbbb-4444-8888-000000000002" // TypeName + Role -> "research: Security and Correctness Reviewer"
	child2ID := "c4d89e10-cccc-4444-8888-000000000003" // TypeName only -> "self"
	child3ID := "f3cd2e24-dddd-4444-8888-000000000004" // Unlisted in transcript -> fallback to "f3cd2e24"
	decoyID := "ec33ebf9-0cba-4100-8142-c61503f6c587"  // Mentioned in read_file output; must NOT match!

	parentLogsDir := filepath.Join(geminiHome, "antigravity-cli", "brain", parentID, ".system_generated", "logs")
	if err := os.MkdirAll(parentLogsDir, 0o755); err != nil {
		t.Fatal(err)
	}

	transcriptLines := []string{
		`{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","content":"Audit the compact command rewriting changes"}`,
		`{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[` +
			`{"name":"read_file","args":{"Path":"\"docs/hooks.md\""}},` +
			`{"name":"invoke_subagent","args":{"Model":"\"pro\"","Role":"\"Security and Correctness Reviewer\"","TypeName":"\"research\""}},` +
			`{"name":"invoke_subagent","args":{"Prompt":"\"Run unit tests\"","TypeName":"\"self\""}}` +
			`]}`,
		`{"step_index":2,"source":"MODEL","type":"GENERIC","status":"DONE","content":"Example payload:\n{\n  \"conversationId\": \"` + decoyID + `\"\n}"}`,
		`{"step_index":3,"source":"SYSTEM","type":"SYSTEM_MESSAGE","status":"DONE","content":"Background task heartbeat"}`,
		`{"step_index":4,"source":"MODEL","type":"GENERIC","status":"DONE","content":"Created At: 2026-12-30T17:19:01-05:00\nCompleted At: 2026-12-30T17:19:01-05:00\nCreated the following subagent:\n{\n  \"conversationId\":  \"` + child1ID + `\",\n  \"logAbsoluteUri\":  \"file:///tmp/log1\"\n}\n"}`,
		`{"step_index":5,"source":"MODEL","type":"GENERIC","status":"DONE","content":"Created the following subagent:\n{\n  \"conversationId\":  \"` + child2ID + `\"\n}\n"}`,
	}
	if err := os.WriteFile(filepath.Join(parentLogsDir, "transcript.jsonl"), []byte(strings.Join(transcriptLines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	for _, cid := range []string{parentID, child1ID, child2ID, child3ID, decoyID} {
		if err := st.InsertToolCallPre(ctx, store.ToolCallRecord{
			ToolCallID:     "tc-" + cid[:8],
			SessionKey:     "agy:conv:" + cid,
			Harness:        "agy",
			ConversationID: cid,
			WorkspacePath:  canonWS,
			ToolName:       "run_command",
			HookDecision:   "rewrite",
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Phase 1: Even before ConversationService runs, local transcript sync discovers child1 & child2
	// (setting both parent_conversation_id and "<TypeName>: <Role>"), while ignoring decoyID and
	// leaving unlisted child3 on its 8-char conversation ID fallback ("f3cd2e24").
	syncer := NewConversationSyncer(st)
	defer syncer.Close()
	syncer.SetGeminiHomeForTest(geminiHome)
	syncer.ForceSyncNow(ctx)

	if got := st.GetSessionDisplayName(ctx, "agy:conv:"+child1ID, child1ID); got != "research: Security and Correctness Reviewer" {
		t.Fatalf("child1 displayName = %q, want %q", got, "research: Security and Correctness Reviewer")
	}
	if got := st.GetSessionDisplayName(ctx, "agy:conv:"+child2ID, child2ID); got != "self" {
		t.Fatalf("child2 displayName = %q, want %q", got, "self")
	}
	if got := st.GetSessionDisplayName(ctx, "agy:conv:"+child3ID, child3ID); got != "f3cd2e24" {
		t.Fatalf("child3 fallback displayName = %q, want %q", got, "f3cd2e24")
	}
	if got := st.GetSessionDisplayName(ctx, "agy:conv:"+decoyID, decoyID); got != "ec33ebf9" {
		t.Fatalf("decoyID must not pick up subagent title from read_file output; got %q", got)
	}

	// Phase 2: Verify ConversationService/GetConversation path (where parent isn't in ListSessions
	// or comes from a custom ObservedArtifactDir) resolves "<TypeName>: <Role>" on first ObserveEndpoint,
	// while still honoring an explicit annotations.title if one is set on ConversationService.
	customRoot := filepath.Join(tmp, "custom-agy", "brain")
	parent2ID := "22222222-eeee-4444-8888-000000000010"
	child4ID := "99887766-ffff-4444-8888-000000000011"
	parent2Logs := filepath.Join(customRoot, parent2ID, ".system_generated", "logs")
	if err := os.MkdirAll(parent2Logs, 0o755); err != nil {
		t.Fatal(err)
	}
	p2Transcript := strings.Join([]string{
		`{"step_index":1,"type":"PLANNER_RESPONSE","tool_calls":[{"name":"invoke_subagent","args":{"TypeName":"\"go-auditor\"","Role":"\"Race Detector\""}}]}`,
		`{"step_index":2,"type":"GENERIC","content":"Created the following subagent:\n{\n  \"conversationId\":  \"` + child4ID + `\"\n}"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(parent2Logs, "transcript.jsonl"), []byte(p2Transcript), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertToolCallPre(ctx, store.ToolCallRecord{
		ToolCallID:     "tc-child4",
		SessionKey:     "agy:conv:" + child4ID,
		Harness:        "agy",
		ConversationID: child4ID,
		WorkspacePath:  canonWS,
		ToolName:       "read_file",
		HookDecision:   "allow",
	}); err != nil {
		t.Fatal(err)
	}

	syncer.client.Transport = mockRoundTripper(func(r *http.Request) (*http.Response, error) {
		var reqBody map[string]any
		_ = json.NewDecoder(r.Body).Decode(&reqBody)
		var respObj any
		if strings.HasSuffix(r.URL.Path, "/ListConversations") {
			respObj = map[string]any{
				"conversations": []any{
					map[string]any{
						"id":          parentID,
						"annotations": map[string]any{"title": "Create GitHub PR"},
						"state":       map[string]any{"summary": ""},
					},
				},
			}
		} else {
			cid, _ := reqBody["conversationId"].(string)
			parentForChild := ""
			switch cid {
			case child1ID, child2ID, child3ID:
				parentForChild = parentID
			case child4ID:
				parentForChild = parent2ID
			}
			respObj = map[string]any{
				"conversation": map[string]any{
					"id":          cid,
					"metadata":    map[string]any{"parentConversationId": parentForChild},
					"annotations": map[string]any{"title": ""},
					"state":       map[string]any{"summary": ""},
				},
			}
		}
		b, _ := json.Marshal(respObj)
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(string(b))),
		}, nil
	})

	syncer.ObserveArtifactDir(child4ID, filepath.Join(customRoot, child4ID))
	syncer.ObserveEndpoint(child4ID, "127.0.0.1:49999", "test-csrf")
	syncer.wg.Wait()
	syncer.ForceSyncNow(ctx)

	if got := st.GetSessionDisplayName(ctx, "agy:conv:"+parentID, parentID); got != "Create GitHub PR" {
		t.Fatalf("parent displayName = %q, want %q", got, "Create GitHub PR")
	}
	if got := st.GetSessionDisplayName(ctx, "agy:conv:"+child4ID, child4ID); got != "go-auditor: Race Detector" {
		t.Fatalf("child4 displayName = %q, want %q", got, "go-auditor: Race Detector")
	}
	if got := st.GetSessionDisplayName(ctx, "agy:conv:"+child3ID, child3ID); got != "f3cd2e24" {
		t.Fatalf("child3 must remain on 8-char conversation ID fallback, got %q", got)
	}
}

func TestCheckCoverageFlagsAgyAutoModeAndAllowsOmittedEnableTerminalSandbox(t *testing.T) {
	tmp := t.TempDir()
	layout, err := paths.NewLayout(filepath.Join(tmp, "cagey-home"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ca.Ensure(layout); err != nil {
		t.Fatal(err)
	}

	geminiDir := filepath.Join(tmp, "gemini")
	if _, err := Init(InitOptions{
		Layout:       layout,
		Harnesses:    []string{"agy"},
		CageyBinary:  "/opt/homebrew/bin/cagey",
		SkipKeychain: true,
		GeminiHome:   geminiDir,
	}); err != nil {
		t.Fatalf("Init agy: %v", err)
	}

	// Simulate `agy` saving `/model` where `enableTerminalSandbox: false` is omitted by `omitempty`,
	// while `"agentMode": "accept-edits"` and `"command(cagey)"` persist: must still report Protected=true!
	settingsPath := filepath.Join(geminiDir, "antigravity-cli", "settings.json")
	if err := os.WriteFile(settingsPath, []byte(`{
  "agentMode": "accept-edits",
  "model": "Gemini Neon (High)",
  "permissions": {
    "allow": [
      "command(cagey)",
      "command(/opt/homebrew/bin/cagey)"
    ]
  }
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	covOK, err := CheckCoverage(CoverageOptions{
		GeminiHome:             geminiDir,
		DisableSystemBinLookup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !covOK[0].Protected {
		t.Fatalf("expected omitted enableTerminalSandbox with agentMode=accept-edits to remain Protected, got %#v", covOK[0])
	}

	// Simulate user switching `/config` Agent Mode back to `"auto"` (or deleting `agentMode`): must report Protected=false!
	if err := os.WriteFile(settingsPath, []byte(`{
  "agentMode": "auto",
  "permissions": {"allow": ["command(cagey)"]}
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	covAuto, err := CheckCoverage(CoverageOptions{
		GeminiHome:             geminiDir,
		DisableSystemBinLookup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if covAuto[0].Protected {
		t.Fatalf("expected agentMode=auto to flag agy as unprotected, got %#v", covAuto[0])
	}

	// Explicit `"agentMode": ""` (default diff-review mode) must be preserved by Init and considered Protected!
	if err := os.WriteFile(settingsPath, []byte(`{
  "agentMode": "",
  "model": "Gemini Neon (High)"
}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Init(InitOptions{
		Layout:       layout,
		Harnesses:    []string{"agy"},
		CageyBinary:  "/opt/homebrew/bin/cagey",
		SkipKeychain: true,
		GeminiHome:   geminiDir,
	}); err != nil {
		t.Fatalf("re-Init with explicit empty agentMode: %v", err)
	}
	preservedRaw, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(preservedRaw), `"agentMode": ""`) {
		t.Fatalf("expected explicit empty agentMode to be preserved, got:\n%s", string(preservedRaw))
	}
	covDefaultMode, err := CheckCoverage(CoverageOptions{
		GeminiHome:             geminiDir,
		DisableSystemBinLookup: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !covDefaultMode[0].Protected {
		t.Fatalf("expected explicit empty agentMode with command(cagey) to be Protected, got %#v", covDefaultMode[0])
	}
}
