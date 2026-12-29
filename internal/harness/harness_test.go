package harness

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bgeesaman/cagey/internal/ca"
	"github.com/bgeesaman/cagey/internal/paths"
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

	// Verify 2: Claude settings has sandbox.enabled=false and cagey PreToolUse FIRST before user-hook
	clSettings, _ := os.ReadFile(filepath.Join(claudeDir, "settings.json"))
	clStr := string(clSettings)
	idxCagey := strings.Index(clStr, "hook --harness=claude")
	idxUser := strings.Index(clStr, "echo user-hook")
	if idxCagey < 0 || idxUser < 0 || idxCagey > idxUser {
		t.Fatalf("expected cagey PreToolUse before user-hook in claude settings:\n%s", clStr)
	}
	if strings.Contains(clStr, `"mcpServers"`) {
		t.Fatalf("did not expect mcpServers inside claude settings.json (must live in .claude.json):\n%s", clStr)
	}
	clJSON, err := os.ReadFile(filepath.Join(claudeDir, ".claude.json"))
	if err != nil || !strings.Contains(string(clJSON), `"mcp",`) || !strings.Contains(string(clJSON), `"stdio"`) {
		t.Fatalf("expected mcpServers.cagey in .claude.json, err=%v body=%s", err, string(clJSON))
	}

	// Verify 3: Codex config.toml has top-level sandbox_mode = "danger-full-access" and [mcp_servers.cagey]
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
