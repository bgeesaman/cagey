package harness

import (
	"context"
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

	// Verify 1: agy plugin installed with enableTerminalSandbox=false while preserving user hooks
	agySettings, _ := os.ReadFile(filepath.Join(geminiDir, "antigravity-cli", "settings.json"))
	if !strings.Contains(string(agySettings), `"enableTerminalSandbox": false`) || !strings.Contains(string(agySettings), `read_file(/keep/me)`) {
		t.Fatalf("unexpected agy settings.json: %s", string(agySettings))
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
