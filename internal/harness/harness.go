package harness

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/bgeesaman/cagey/internal/paths"
)

var AllSupportedHarnesses = []string{"agy", "claude", "codex", "omp", "pi"}

type InitOptions struct {
	Layout       *paths.Layout
	Harnesses    []string // optional explicit subset; empty = auto-detect installed CLIs / config dirs
	CageyBinary  string
	ProxyAddress string
	SkipKeychain bool
	GeminiHome   string
	ClaudeHome   string
	CodexHome    string
	OmpHome      string
	PiHome       string
}

type InitReport struct {
	ConfiguredHarnesses []string `json:"configuredHarnesses"`
}

type UninstallOptions struct {
	Layout       *paths.Layout
	Harnesses    []string
	SkipKeychain bool
	GeminiHome   string
	ClaudeHome   string
	CodexHome    string
	OmpHome      string
	PiHome       string
}

// Init installs `cagey` across detected or explicitly selected harnesses.
func Init(opts InitOptions) (InitReport, error) {
	if opts.Layout == nil {
		return InitReport{}, fmt.Errorf("Layout is required")
	}
	binPath, err := resolveCageyBinary(opts.CageyBinary)
	if err != nil {
		return InitReport{}, err
	}
	proxyAddr := strings.TrimSpace(opts.ProxyAddress)
	if proxyAddr == "" {
		proxyAddr = "127.0.0.1:11111"
	}

	dirs, err := resolveAllHomes(opts.GeminiHome, opts.ClaudeHome, opts.CodexHome, opts.OmpHome, opts.PiHome)
	if err != nil {
		return InitReport{}, err
	}

	var report InitReport
	targets := selectHarnesses(opts.Harnesses, dirs)
	for _, h := range targets {
		switch h {
		case "agy":
			if err := initAgy(dirs.gemini, binPath, proxyAddr, opts.Layout); err != nil {
				return report, fmt.Errorf("init agy: %w", err)
			}
		case "claude":
			if err := initClaude(dirs.claude, binPath, opts.Layout); err != nil {
				return report, fmt.Errorf("init claude: %w", err)
			}
		case "codex":
			if err := initCodex(dirs.codex, binPath, opts.Layout); err != nil {
				return report, fmt.Errorf("init codex: %w", err)
			}
		case "omp":
			if err := initPiStyle(dirs.omp, "omp", binPath); err != nil {
				return report, fmt.Errorf("init omp: %w", err)
			}
		case "pi":
			if err := initPiStyle(dirs.pi, "pi", binPath); err != nil {
				return report, fmt.Errorf("init pi: %w", err)
			}
		default:
			return report, fmt.Errorf("unsupported harness %q", h)
		}
		report.ConfiguredHarnesses = append(report.ConfiguredHarnesses, h)
	}
	return report, nil
}

// Uninstall cleanly removes `cagey` integrations and restores pre-cagey backups across all target harnesses.
func Uninstall(opts UninstallOptions) ([]string, error) {
	if opts.Layout == nil {
		return nil, fmt.Errorf("Layout is required")
	}
	dirs, err := resolveAllHomes(opts.GeminiHome, opts.ClaudeHome, opts.CodexHome, opts.OmpHome, opts.PiHome)
	if err != nil {
		return nil, err
	}

	targets := opts.Harnesses
	if len(targets) == 0 {
		targets = AllSupportedHarnesses
	}

	var removed []string
	for _, rawH := range targets {
		h := strings.ToLower(strings.TrimSpace(rawH))
		switch h {
		case "agy":
			if err := uninstallAgy(dirs.gemini, opts.Layout); err != nil {
				return removed, err
			}
		case "claude":
			if err := uninstallClaude(dirs.claude); err != nil {
				return removed, err
			}
		case "codex":
			if err := uninstallCodex(dirs.codex); err != nil {
				return removed, err
			}
		case "omp":
			if err := uninstallPiStyle(dirs.omp); err != nil {
				return removed, err
			}
		case "pi":
			if err := uninstallPiStyle(dirs.pi); err != nil {
				return removed, err
			}
		}
		removed = append(removed, h)
	}
	return removed, nil
}

type CoverageOptions struct {
	IgnoredHarnesses       []string
	UserHomeOverride       string
	SearchBinDirs          []string // optional explicit bin dirs (used in tests when DisableSystemBinLookup is true)
	DisableSystemBinLookup bool
	GeminiHome             string
	ClaudeHome             string
	CodexHome              string
	OmpHome                string
	PiHome                 string
}

type HarnessCoverage struct {
	Harness    string `json:"harness"`
	Installed  bool   `json:"installed"`
	Protected  bool   `json:"protected"`
	Ignored    bool   `json:"ignored,omitempty"`
	BinaryPath string `json:"binaryPath,omitempty"`
	ConfigDir  string `json:"configDir,omitempty"`
	Detail     string `json:"detail,omitempty"`
}

func (c HarnessCoverage) NeedsAttention() bool {
	return c.Installed && !c.Protected && !c.Ignored
}

// CheckCoverage inspects all 5 supported CLI harnesses on disk + PATH/user bin dirs and reports
// which ones are installed and whether cagey's hooks/extensions are intact.
func CheckCoverage(opts CoverageOptions) ([]HarnessCoverage, error) {
	dirs, err := resolveAllHomes(opts.GeminiHome, opts.ClaudeHome, opts.CodexHome, opts.OmpHome, opts.PiHome)
	if err != nil {
		return nil, err
	}
	userHome := strings.TrimSpace(opts.UserHomeOverride)
	if userHome == "" {
		userHome, _ = os.UserHomeDir()
	}
	ignoredSet := make(map[string]bool, len(opts.IgnoredHarnesses))
	for _, h := range opts.IgnoredHarnesses {
		nh := strings.ToLower(strings.TrimSpace(h))
		if nh != "" {
			ignoredSet[nh] = true
		}
	}

	out := make([]HarnessCoverage, 0, len(AllSupportedHarnesses))
	for _, h := range AllSupportedHarnesses {
		cov := HarnessCoverage{
			Harness: h,
			Ignored: ignoredSet[h],
		}
		binPath := locateHarnessBinary(h, userHome, opts.SearchBinDirs, opts.DisableSystemBinLookup)
		cov.BinaryPath = binPath

		switch h {
		case "agy":
			cov.ConfigDir = dirs.gemini
			agySub := filepath.Join(dirs.gemini, "antigravity-cli")
			pluginDir := filepath.Join(dirs.gemini, "config", "plugins", "cagey")
			cov.Installed = binPath != "" || pathExists(agySub) || pathExists(pluginDir)
			if cov.Installed {
				cov.Protected, cov.Detail = checkAgyProtected(dirs.gemini)
			}
		case "claude":
			cov.ConfigDir = dirs.claude
			cov.Installed = binPath != "" || pathExists(dirs.claude)
			if cov.Installed {
				cov.Protected, cov.Detail = checkClaudeProtected(dirs.claude)
			}
		case "codex":
			cov.ConfigDir = dirs.codex
			cov.Installed = binPath != "" || pathExists(dirs.codex)
			if cov.Installed {
				cov.Protected, cov.Detail = checkCodexProtected(dirs.codex)
			}
		case "omp":
			cov.ConfigDir = dirs.omp
			cov.Installed = binPath != "" || pathExists(dirs.omp)
			if cov.Installed {
				cov.Protected, cov.Detail = checkPiStyleProtected(dirs.omp, "omp")
			}
		case "pi":
			cov.ConfigDir = dirs.pi
			cov.Installed = binPath != "" || pathExists(dirs.pi)
			if cov.Installed {
				cov.Protected, cov.Detail = checkPiStyleProtected(dirs.pi, "pi")
			}
		}

		if !cov.Installed {
			cov.Detail = "not installed"
		} else if cov.Protected && cov.Detail == "" {
			cov.Detail = "protected"
		}
		out = append(out, cov)
	}
	return out, nil
}

func pathExists(p string) bool {
	if strings.TrimSpace(p) == "" {
		return false
	}
	_, err := os.Stat(p)
	return err == nil
}

func isExecutableFile(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0
}

func locateHarnessBinary(binName, userHome string, extraDirs []string, disableSystem bool) string {
	for _, d := range extraDirs {
		if strings.TrimSpace(d) == "" {
			continue
		}
		cand := filepath.Join(d, binName)
		if isExecutableFile(cand) {
			return cand
		}
	}
	if disableSystem {
		return ""
	}
	if found, err := exec.LookPath(binName); err == nil && found != "" {
		return found
	}
	var searchDirs []string
	searchDirs = append(searchDirs, "/opt/homebrew/bin", "/usr/local/bin")
	if userHome != "" {
		searchDirs = append(searchDirs,
			filepath.Join(userHome, ".local", "bin"),
			filepath.Join(userHome, ".bun", "bin"),
			filepath.Join(userHome, ".npm-global", "bin"),
			filepath.Join(userHome, ".volta", "bin"),
			filepath.Join(userHome, ".asdf", "shims"),
			filepath.Join(userHome, ".local", "share", "mise", "shims"),
			filepath.Join(userHome, ".cargo", "bin"),
			filepath.Join(userHome, "go", "bin"),
		)
		if nvmBins, err := filepath.Glob(filepath.Join(userHome, ".nvm", "versions", "node", "*", "bin")); err == nil {
			searchDirs = append(searchDirs, nvmBins...)
		}
	}
	for _, d := range searchDirs {
		cand := filepath.Join(d, binName)
		if isExecutableFile(cand) {
			return cand
		}
	}
	return ""
}

func checkAgyProtected(geminiDir string) (bool, string) {
	pluginDir := filepath.Join(geminiDir, "config", "plugins", "cagey")
	pluginHooks, pErr := os.ReadFile(filepath.Join(pluginDir, "hooks.json"))
	globalHooks, gErr := os.ReadFile(filepath.Join(geminiDir, "config", "hooks.json"))
	hasPluginHook := pErr == nil && strings.Contains(string(pluginHooks), "hook")
	hasGlobalHook := gErr == nil && strings.Contains(string(globalHooks), "cagey") && strings.Contains(string(globalHooks), "hook")
	if !hasPluginHook && !hasGlobalHook {
		return false, "missing Antigravity cagey PreToolUse hook"
	}
	if hasPluginHook && !hasGlobalHook {
		cfgPath := filepath.Join(geminiDir, "config", "config.json")
		if cfgRoot, cfgExisted, err := readJSONMap(cfgPath); err == nil && cfgExisted {
			if pluginsMap, ok := cfgRoot["plugins"].(map[string]any); ok {
				if cageyMap, ok := pluginsMap["cagey"].(map[string]any); ok {
					if en, ok := cageyMap["enabled"].(bool); ok && !en {
						return false, "cagey plugin disabled in config.json"
					}
				}
			}
		}
	}

	settingsPath := filepath.Join(geminiDir, "antigravity-cli", "settings.json")
	root, existed, err := readJSONMap(settingsPath)
	if err != nil || !existed {
		return false, "missing Antigravity settings.json (agentMode defaults to auto sandbox)"
	}
	if ets, ok := root["enableTerminalSandbox"].(bool); ok && ets {
		return false, "Antigravity enableTerminalSandbox is true (outer Seatbelt conflicts with cagey)"
	}
	modeVal, hasMode := root["agentMode"].(string)
	if !hasMode || strings.EqualFold(strings.TrimSpace(modeVal), "auto") {
		return false, "Antigravity agentMode is auto (outer Seatbelt conflicts with cagey)"
	}
	if !hasAgyCommandAllowRule(root) {
		return false, "Antigravity settings.json missing command(cagey) allow rule"
	}
	return true, "protected"
}

func hasAgyCommandAllowRule(root map[string]any) bool {
	perms, _ := root["permissions"].(map[string]any)
	if perms == nil {
		return false
	}
	allowList, _ := perms["allow"].([]any)
	for _, item := range allowList {
		s, ok := item.(string)
		if !ok {
			continue
		}
		s = strings.TrimSpace(s)
		if s == "command(cagey)" || (strings.HasPrefix(s, "command(") && strings.HasSuffix(s, "/cagey)")) {
			return true
		}
	}
	return false
}

func hasCageyHookEntry(raw any, harnessHint string) bool {
	arr, ok := raw.([]any)
	if !ok {
		return false
	}
	for _, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		inner, ok := m["hooks"].([]any)
		if !ok {
			continue
		}
		for _, h := range inner {
			if hm, ok := h.(map[string]any); ok {
				cmd, _ := hm["command"].(string)
				if isManagedCageyHookCommand(cmd, harnessHint) {
					return true
				}
			}
		}
	}
	return false
}

func checkClaudeProtected(claudeDir string) (bool, string) {
	settingsPath := filepath.Join(claudeDir, "settings.json")
	root, existed, err := readJSONMap(settingsPath)
	if err != nil || !existed {
		return false, "missing Claude settings.json hooks"
	}
	hooksObj, _ := root["hooks"].(map[string]any)
	if hooksObj == nil || !hasCageyHookEntry(hooksObj["PreToolUse"], "claude") {
		return false, "missing cagey PreToolUse hook in Claude settings.json"
	}
	return true, "protected"
}

func checkCodexProtected(codexDir string) (bool, string) {
	hooksPath := filepath.Join(codexDir, "hooks.json")
	hooksRoot, existed, err := readJSONMap(hooksPath)
	if err != nil || !existed {
		return false, "missing Codex hooks.json"
	}
	hooksObj, _ := hooksRoot["hooks"].(map[string]any)
	if hooksObj == nil || !hasCageyHookEntry(hooksObj["PreToolUse"], "codex") {
		return false, "missing cagey PreToolUse hook in Codex hooks.json"
	}
	return true, "protected"
}

func checkPiStyleProtected(rootDir, harnessName string) (bool, string) {
	extPath := filepath.Join(rootDir, "agent", "extensions", "cagey.ts")
	data, err := os.ReadFile(extPath)
	if err != nil || len(bytes.TrimSpace(data)) == 0 {
		return false, fmt.Sprintf("missing %s cagey.ts extension", harnessName)
	}
	return true, "protected"
}

const PreToolHookTimeoutSeconds = 240

// isManagedCageyHookCommand strictly matches a cagey-managed hook command (`<cagey-bin> hook [--harness=<h>]`),
// rejecting unrelated user tools that happen to pass `hook --harness=...` or contain `cagey` in a directory name.
func isManagedCageyHookCommand(cmd, harnessHint string) bool {
	tokens, ok := splitSimpleHookCommand(cmd)
	if !ok || len(tokens) < 2 {
		return false
	}
	if filepath.Base(tokens[0]) != "cagey" || tokens[1] != "hook" {
		return false
	}
	rest := tokens[2:]
	want := strings.ToLower(strings.TrimSpace(harnessHint))
	checkHarness := func(val string) bool {
		v := strings.ToLower(strings.TrimSpace(val))
		if v == "" {
			return false
		}
		if want != "" {
			return v == want
		}
		for _, sup := range AllSupportedHarnesses {
			if v == sup {
				return true
			}
		}
		return false
	}
	switch len(rest) {
	case 0:
		return want == "" || want == "agy"
	case 1:
		if strings.HasPrefix(rest[0], "--harness=") {
			return checkHarness(strings.TrimPrefix(rest[0], "--harness="))
		}
		if strings.HasPrefix(rest[0], "-harness=") {
			return checkHarness(strings.TrimPrefix(rest[0], "-harness="))
		}
		return false
	case 2:
		if rest[0] == "--harness" || rest[0] == "-harness" {
			return checkHarness(rest[1])
		}
		return false
	default:
		return false
	}
}

func splitSimpleHookCommand(s string) ([]string, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, false
	}
	var tokens []string
	var cur strings.Builder
	inToken := false
	inSingle := false
	inDouble := false

	for i := 0; i < len(s); i++ {
		c := s[i]
		if inSingle {
			if c == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if inDouble {
			if c == '"' {
				inDouble = false
				continue
			}
			if c == '$' || c == '`' {
				return nil, false
			}
			if c == '\\' && i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
				continue
			}
			cur.WriteByte(c)
			continue
		}
		switch c {
		case ' ', '\t':
			if inToken {
				tokens = append(tokens, cur.String())
				cur.Reset()
				inToken = false
			}
		case '\'':
			inSingle = true
			inToken = true
		case '"':
			inDouble = true
			inToken = true
		case ';', '|', '&', '<', '>', '`', '$', '\n', '\r':
			return nil, false
		case '\\':
			if i+1 >= len(s) {
				return nil, false
			}
			i++
			inToken = true
			cur.WriteByte(s[i])
		default:
			inToken = true
			cur.WriteByte(c)
		}
	}
	if inSingle || inDouble {
		return nil, false
	}
	if inToken {
		tokens = append(tokens, cur.String())
	}
	return tokens, true
}

// RefreshExistingPiExtensions updates already-installed omp/pi cagey.ts extensions in place on daemon
// startup so upgraded cagey binaries keep their zero-dep TypeScript shim current without touching unconfigured agents.
func RefreshExistingPiExtensions(cageyBin, userHomeOverride string) {
	if strings.TrimSpace(cageyBin) == "" {
		return
	}
	dirs, err := resolveAllHomes("", "", "", "", "")
	if err != nil {
		return
	}
	if strings.TrimSpace(userHomeOverride) != "" {
		uh := paths.RealPathClean(userHomeOverride)
		dirs.omp = filepath.Join(uh, ".omp")
		dirs.pi = filepath.Join(uh, ".pi")
	}
	for _, pair := range []struct {
		name string
		dir  string
	}{
		{"omp", dirs.omp},
		{"pi", dirs.pi},
	} {
		extPath := filepath.Join(pair.dir, "agent", "extensions", "cagey.ts")
		existing, err := os.ReadFile(extPath)
		if err != nil || len(bytes.TrimSpace(existing)) == 0 {
			continue
		}
		rendered := RenderPiExtensionTS(cageyBin, pair.name)
		if !bytes.Equal(existing, rendered) {
			_ = paths.WritePublicFile(extPath, rendered)
		}
	}
}

// RefreshExistingHookTimeouts upgrades existing cagey-managed PreToolUse hook entries with
// legacy `"timeout": 60` to `240` across Antigravity, Claude Code, and Codex config files
// without modifying user-owned hooks or touching uninitialized harnesses.
func RefreshExistingHookTimeouts(userHomeOverride string) {
	dirs, err := resolveAllHomes("", "", "", "", "")
	if err != nil {
		return
	}
	if strings.TrimSpace(userHomeOverride) != "" {
		uh := paths.RealPathClean(userHomeOverride)
		if os.Getenv(paths.EnvGeminiHome) == "" && os.Getenv(paths.EnvAgyHome) == "" {
			dirs.gemini = filepath.Join(uh, ".gemini")
		}
		if os.Getenv(paths.EnvClaudeHome) == "" {
			dirs.claude = filepath.Join(uh, ".claude")
		}
		if os.Getenv(paths.EnvCodexHome) == "" {
			dirs.codex = filepath.Join(uh, ".codex")
		}
	}

	upgradeHookList := func(raw any, harnessHint string) bool {
		arr, ok := raw.([]any)
		if !ok {
			return false
		}
		changed := false
		for _, item := range arr {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			inner, ok := m["hooks"].([]any)
			if !ok {
				continue
			}
			for _, h := range inner {
				hm, ok := h.(map[string]any)
				if !ok {
					continue
				}
				cmd, _ := hm["command"].(string)
				if !isManagedCageyHookCommand(cmd, harnessHint) {
					continue
				}
				if tVal, ok := hm["timeout"].(float64); ok && int(tVal) == 60 {
					hm["timeout"] = PreToolHookTimeoutSeconds
					changed = true
				}
			}
		}
		return changed
	}

	for _, agyHooksPath := range []string{
		filepath.Join(dirs.gemini, "config", "plugins", "cagey", "hooks.json"),
		filepath.Join(dirs.gemini, "config", "hooks.json"),
	} {
		if !pathExists(agyHooksPath) {
			continue
		}
		root, existed, err := readJSONMap(agyHooksPath)
		if err != nil || !existed {
			continue
		}
		if cageyObj, ok := root["cagey"].(map[string]any); ok {
			if upgradeHookList(cageyObj["PreToolUse"], "agy") {
				_ = writeJSONMapAtomic(agyHooksPath, root)
			}
		}
	}

	for _, target := range []struct {
		path    string
		harness string
	}{
		{filepath.Join(dirs.claude, "settings.json"), "claude"},
		{filepath.Join(dirs.codex, "hooks.json"), "codex"},
	} {
		if !pathExists(target.path) {
			continue
		}
		root, existed, err := readJSONMap(target.path)
		if err != nil || !existed {
			continue
		}
		if hooksObj, ok := root["hooks"].(map[string]any); ok {
			if upgradeHookList(hooksObj["PreToolUse"], target.harness) {
				_ = writeJSONMapAtomic(target.path, root)
			}
		}
	}
}

// --- 1. Antigravity (`agy`) Adapter ---

func initAgy(geminiDir, cageyBin, _ string, layout *paths.Layout) error {
	settingsPath := filepath.Join(geminiDir, "antigravity-cli", "settings.json")
	if err := os.MkdirAll(filepath.Dir(settingsPath), 0o755); err != nil {
		return err
	}
	root, existed, err := readJSONMap(settingsPath)
	if err != nil {
		return err
	}
	if existed {
		_ = createBackupOnce(settingsPath)
	}

	// Disable stock static terminal sandbox and switch out of `"auto"` mode (which forces Antigravity's
	// built-in Seatbelt on even when `enableTerminalSandbox` is false) into `"accept-edits"` so `cagey`
	// handles per-command Seatbelt without XNU nesting.
	root["enableTerminalSandbox"] = false
	delete(root, "sandboxProxy")
	rawMode, hasMode := root["agentMode"]
	curMode, isStr := rawMode.(string)
	if !hasMode || !isStr || strings.EqualFold(strings.TrimSpace(curMode), "auto") {
		root["agentMode"] = "accept-edits"
	}

	perms, _ := root["permissions"].(map[string]any)
	if perms == nil {
		perms = make(map[string]any)
	}
	var allowList []any
	if existing, ok := perms["allow"].([]any); ok {
		allowList = existing
	}
	requiredPerms := []string{
		fmt.Sprintf("read_file(%s)", layout.CABundlePath),
		"command(cagey)",
	}
	if cleanBin := strings.TrimSpace(cageyBin); cleanBin != "" && cleanBin != "cagey" {
		requiredPerms = append(requiredPerms, fmt.Sprintf("command(%s)", cleanBin))
	}
	for _, entry := range requiredPerms {
		found := false
		for _, item := range allowList {
			if s, ok := item.(string); ok && strings.TrimSpace(s) == entry {
				found = true
				break
			}
		}
		if !found {
			allowList = append(allowList, entry)
		}
	}
	perms["allow"] = allowList
	root["permissions"] = perms
	if err := writeJSONMapAtomic(settingsPath, root); err != nil {
		return err
	}

	// Install native Antigravity plugin bundle under `<geminiDir>/config/plugins/cagey/`
	pluginDir := filepath.Join(geminiDir, "config", "plugins", "cagey")
	rulesDir := filepath.Join(pluginDir, "rules")
	skillDir := filepath.Join(pluginDir, "skills", "cagey")
	for _, d := range []string{pluginDir, rulesDir, skillDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}
	if err := paths.WritePublicFile(filepath.Join(pluginDir, "plugin.json"), RenderAgyPluginJSON()); err != nil {
		return err
	}
	if err := paths.WritePublicFile(filepath.Join(pluginDir, "hooks.json"), RenderAgyHooksJSON(cageyBin)); err != nil {
		return err
	}
	if err := paths.WritePublicFile(filepath.Join(pluginDir, "mcp_config.json"), RenderAgyMCPConfigJSON(cageyBin)); err != nil {
		return err
	}
	agentsMD := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(FencedAgentInstructions, "<!-- cagey:begin -->"), "<!-- cagey:end -->")) + "\n"
	if err := paths.WritePublicFile(filepath.Join(rulesDir, "AGENTS.md"), []byte(agentsMD)); err != nil {
		return err
	}
	if err := paths.WritePublicFile(filepath.Join(skillDir, "SKILL.md"), []byte(AgySkillMarkdown)); err != nil {
		return err
	}

	// Ensure `<geminiDir>/config/config.json` enables `plugins.cagey` if `config.json` exists
	cfgPath := filepath.Join(geminiDir, "config", "config.json")
	if cfgRoot, cfgExisted, err := readJSONMap(cfgPath); err == nil && cfgExisted {
		if pluginsMap, ok := cfgRoot["plugins"].(map[string]any); ok {
			pluginsMap["cagey"] = map[string]any{"enabled": true}
			cfgRoot["plugins"] = pluginsMap
			_ = writeJSONMapAtomic(cfgPath, cfgRoot)
		}
	}
	return nil
}

func uninstallAgy(geminiDir string, layout *paths.Layout) error {
	_ = os.RemoveAll(filepath.Join(geminiDir, "config", "plugins", "cagey"))

	settingsPath := filepath.Join(geminiDir, "antigravity-cli", "settings.json")
	root, existed, err := readJSONMap(settingsPath)
	if err != nil || !existed {
		return err
	}
	bakPath := settingsPath + ".cagey.bak"
	origAllowSet := make(map[string]bool)
	if bakRoot, hasBak, _ := readJSONMap(bakPath); hasBak {
		if origETS, ok := bakRoot["enableTerminalSandbox"]; ok {
			root["enableTerminalSandbox"] = origETS
		} else {
			delete(root, "enableTerminalSandbox")
		}
		if origAM, ok := bakRoot["agentMode"]; ok {
			root["agentMode"] = origAM
		} else {
			delete(root, "agentMode")
		}
		if origSB, ok := bakRoot["sandboxProxy"]; ok {
			root["sandboxProxy"] = origSB
		}
		if bakPerms, ok := bakRoot["permissions"].(map[string]any); ok {
			if bakAllow, ok := bakPerms["allow"].([]any); ok {
				for _, item := range bakAllow {
					if s, ok := item.(string); ok {
						origAllowSet[strings.TrimSpace(s)] = true
					}
				}
			}
		}
	} else {
		delete(root, "enableTerminalSandbox")
		if am, ok := root["agentMode"].(string); ok && am == "accept-edits" {
			delete(root, "agentMode")
		}
	}

	caPermEntry := fmt.Sprintf("read_file(%s)", layout.CABundlePath)
	isManagedAgyPerm := func(entry string) bool {
		entry = strings.TrimSpace(entry)
		if origAllowSet[entry] {
			return false
		}
		if entry == caPermEntry || entry == "command(cagey)" {
			return true
		}
		return strings.HasPrefix(entry, "command(") && strings.HasSuffix(entry, "/cagey)")
	}
	if perms, ok := root["permissions"].(map[string]any); ok {
		if allowList, ok := perms["allow"].([]any); ok {
			filtered := make([]any, 0, len(allowList))
			for _, item := range allowList {
				if s, ok := item.(string); ok && isManagedAgyPerm(s) {
					continue
				}
				filtered = append(filtered, item)
			}
			if len(filtered) == 0 {
				delete(perms, "allow")
			} else {
				perms["allow"] = filtered
			}
		}
		if len(perms) == 0 {
			delete(root, "permissions")
		} else {
			root["permissions"] = perms
		}
	}
	if err := writeJSONMapAtomic(settingsPath, root); err != nil {
		return err
	}
	_ = os.Remove(bakPath)
	return nil
}

// --- 2. Claude Code (`claude`) Adapter ---

func initClaude(claudeDir, cageyBin string, layout *paths.Layout) error {
	if err := os.MkdirAll(claudeDir, 0o755); err != nil {
		return err
	}
	settingsPath := filepath.Join(claudeDir, "settings.json")
	root, existed, err := readJSONMap(settingsPath)
	if err != nil {
		return err
	}
	if existed {
		_ = createBackupOnce(settingsPath)
	}

	// Disable stock static Claude sandbox
	sbMap, _ := root["sandbox"].(map[string]any)
	if sbMap == nil {
		sbMap = make(map[string]any)
	}
	sbMap["enabled"] = false
	root["sandbox"] = sbMap

	// Inject CA bundle & CAGEY_HOME into env
	envMap, _ := root["env"].(map[string]any)
	if envMap == nil {
		envMap = make(map[string]any)
	}
	envMap["CAGEY_HOME"] = layout.Root
	envMap["SSL_CERT_FILE"] = layout.CABundlePath
	envMap["NODE_EXTRA_CA_CERTS"] = layout.CABundlePath
	envMap["CURL_CA_BUNDLE"] = layout.CABundlePath
	root["env"] = envMap

	// Place cagey PreToolUse FIRST in array + PostToolUse
	hookCmd := formatShellBinCmd(cageyBin, "hook --harness=claude")
	cageyPreEntry := map[string]any{
		"matcher": "*",
		"hooks": []any{
			map[string]any{
				"type":    "command",
				"command": hookCmd,
				"timeout": PreToolHookTimeoutSeconds,
			},
		},
	}
	cageyPostEntry := map[string]any{
		"matcher": "*",
		"hooks": []any{
			map[string]any{
				"type":    "command",
				"command": hookCmd,
				"timeout": 10,
			},
		},
	}

	hooksObj, _ := root["hooks"].(map[string]any)
	if hooksObj == nil {
		hooksObj = make(map[string]any)
	}
	hooksObj["PreToolUse"] = prependUniqueClaudeHook(hooksObj["PreToolUse"], cageyPreEntry)
	hooksObj["PostToolUse"] = prependUniqueClaudeHook(hooksObj["PostToolUse"], cageyPostEntry)
	root["hooks"] = hooksObj

	// Remove any legacy mcpServers key from `<claudeDir>/settings.json` (Claude Code reads user MCPs from `~/.claude.json`)
	delete(root, "mcpServers")

	if err := writeJSONMapAtomic(settingsPath, root); err != nil {
		return err
	}

	// Register `mcpServers.cagey` in `~/.claude.json` (or `<claudeDir>/.claude.json` when isolated in tests)
	claudeJSON := claudeUserJSONPath(claudeDir)
	cjRoot, cjExisted, err := readJSONMap(claudeJSON)
	if err != nil {
		return err
	}
	if cjExisted {
		_ = createBackupOnce(claudeJSON)
	}
	mcpSrvs, _ := cjRoot["mcpServers"].(map[string]any)
	if mcpSrvs == nil {
		mcpSrvs = make(map[string]any)
	}
	mcpSrvs["cagey"] = map[string]any{
		"type":    "stdio",
		"command": cageyBin,
		"args":    []string{"mcp", "--harness=claude"},
		"env": map[string]any{
			"CAGEY_HOME": layout.Root,
		},
	}
	cjRoot["mcpServers"] = mcpSrvs
	if err := writeJSONMapAtomic(claudeJSON, cjRoot); err != nil {
		return err
	}

	// Update `<claudeDir>/CLAUDE.md` with fenced guidance block
	return upsertFencedMarkdown(filepath.Join(claudeDir, "CLAUDE.md"), FencedAgentInstructions)
}

func claudeUserJSONPath(claudeDir string) string {
	if override := strings.TrimSpace(os.Getenv("CAGEY_CLAUDE_JSON")); override != "" {
		return paths.RealPathClean(override)
	}
	if filepath.Base(claudeDir) == ".claude" {
		return filepath.Join(filepath.Dir(claudeDir), ".claude.json")
	}
	return filepath.Join(claudeDir, ".claude.json")
}

func uninstallClaude(claudeDir string) error {
	settingsPath := filepath.Join(claudeDir, "settings.json")
	root, existed, err := readJSONMap(settingsPath)
	if err != nil {
		return err
	}
	if existed {
		bakPath := settingsPath + ".cagey.bak"
		bakRoot, hasBak, _ := readJSONMap(bakPath)
		if hasBak {
			if origSB, ok := bakRoot["sandbox"]; ok {
				root["sandbox"] = origSB
			} else {
				delete(root, "sandbox")
			}
		} else {
			delete(root, "sandbox")
		}

		if envMap, ok := root["env"].(map[string]any); ok {
			for _, k := range []string{"CAGEY_HOME", "SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS", "CURL_CA_BUNDLE"} {
				delete(envMap, k)
			}
			if len(envMap) == 0 {
				delete(root, "env")
			}
		}

		if hooksObj, ok := root["hooks"].(map[string]any); ok {
			for _, ev := range []string{"PreToolUse", "PostToolUse"} {
				cleaned := removeCageyClaudeHooks(hooksObj[ev])
				if len(cleaned) == 0 {
					delete(hooksObj, ev)
				} else {
					hooksObj[ev] = cleaned
				}
			}
			if len(hooksObj) == 0 {
				delete(root, "hooks")
			}
		}

		delete(root, "mcpServers")

		if err := writeJSONMapAtomic(settingsPath, root); err != nil {
			return err
		}
		_ = os.Remove(bakPath)
	}

	claudeJSON := claudeUserJSONPath(claudeDir)
	if cjRoot, cjExisted, err := readJSONMap(claudeJSON); err == nil && cjExisted {
		if mcpSrvs, ok := cjRoot["mcpServers"].(map[string]any); ok {
			delete(mcpSrvs, "cagey")
			if len(mcpSrvs) == 0 {
				delete(cjRoot, "mcpServers")
			} else {
				cjRoot["mcpServers"] = mcpSrvs
			}
			_ = writeJSONMapAtomic(claudeJSON, cjRoot)
		}
		_ = os.Remove(claudeJSON + ".cagey.bak")
	}

	return removeFencedMarkdown(filepath.Join(claudeDir, "CLAUDE.md"))
}

func prependUniqueClaudeHook(existing any, cageyEntry map[string]any) []any {
	cleaned := removeCageyClaudeHooks(existing)
	out := make([]any, 0, 1+len(cleaned))
	out = append(out, cageyEntry)
	out = append(out, cleaned...)
	return out
}

func removeCageyClaudeHooks(existing any) []any {
	arr, ok := existing.([]any)
	if !ok {
		return nil
	}
	var out []any
	for _, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			out = append(out, item)
			continue
		}
		isCagey := false
		if inner, ok := m["hooks"].([]any); ok {
			for _, h := range inner {
				if hm, ok := h.(map[string]any); ok {
					cmd, _ := hm["command"].(string)
					if isManagedCageyHookCommand(cmd, "claude") || isManagedCageyHookCommand(cmd, "codex") {
						isCagey = true
						break
					}
				}
			}
		}
		if !isCagey {
			out = append(out, item)
		}
	}
	return out
}

// --- 3. OpenAI Codex (`codex`) Adapter ---

const (
	codexTOMLBegin = "# --- cagey:begin ---"
	codexTOMLEnd   = "# --- cagey:end ---"
)

func initCodex(codexDir, cageyBin string, layout *paths.Layout) error {
	if err := os.MkdirAll(codexDir, 0o755); err != nil {
		return err
	}

	// 1. `<codexDir>/hooks.json`
	hooksPath := filepath.Join(codexDir, "hooks.json")
	hooksRoot, existed, err := readJSONMap(hooksPath)
	if err != nil {
		return err
	}
	if existed {
		_ = createBackupOnce(hooksPath)
	}
	hookCmd := formatShellBinCmd(cageyBin, "hook --harness=codex")
	cageyPreEntry := map[string]any{
		"matcher": "*",
		"hooks": []any{
			map[string]any{
				"type":    "command",
				"command": hookCmd,
				"timeout": PreToolHookTimeoutSeconds,
			},
		},
	}
	cageyPostEntry := map[string]any{
		"matcher": "*",
		"hooks": []any{
			map[string]any{
				"type":    "command",
				"command": hookCmd,
				"timeout": 10,
			},
		},
	}
	hooksObj, _ := hooksRoot["hooks"].(map[string]any)
	if hooksObj == nil {
		hooksObj = make(map[string]any)
	}
	hooksObj["PreToolUse"] = prependUniqueClaudeHook(hooksObj["PreToolUse"], cageyPreEntry)
	hooksObj["PostToolUse"] = prependUniqueClaudeHook(hooksObj["PostToolUse"], cageyPostEntry)
	hooksRoot["hooks"] = hooksObj
	if err := writeJSONMapAtomic(hooksPath, hooksRoot); err != nil {
		return err
	}

	// 2. `<codexDir>/config.toml`: set `sandbox_mode = "danger-full-access"` + `[mcp_servers.cagey]`
	tomlPath := filepath.Join(codexDir, "config.toml")
	var origTOML string
	if raw, err := os.ReadFile(tomlPath); err == nil {
		_ = createBackupOnce(tomlPath)
		origTOML = string(raw)
	}
	cleanedTOML := stripFencedBlock(origTOML, codexTOMLBegin, codexTOMLEnd)
	// Comment out any competing top-level `sandbox_mode = ...` line before first `[section]`
	cleanedTOML = commentTopLevelSandboxMode(cleanedTOML)

	binJSON, _ := json.Marshal(cageyBin)
	homeJSON, _ := json.Marshal(layout.Root)
	caJSON, _ := json.Marshal(layout.CABundlePath)
	fencedTOML := fmt.Sprintf(`%s
sandbox_mode = "danger-full-access"

[mcp_servers.cagey]
command = %s
args = ["mcp", "--harness=codex"]

[mcp_servers.cagey.env]
CAGEY_HOME = %s
SSL_CERT_FILE = %s
%s
`, codexTOMLBegin, string(binJSON), string(homeJSON), string(caJSON), codexTOMLEnd)

	// Top-level keys in TOML MUST appear before any `[table]` section header!
	topDirective := "# cagey top-level sandbox override (restored by cagey uninstall)\nsandbox_mode = \"danger-full-access\"\n"
	cleanedTOML = removeExactLine(cleanedTOML, "# cagey top-level sandbox override (restored by cagey uninstall)")
	fencedMCPOnly := fmt.Sprintf(`%s
[mcp_servers.cagey]
command = %s
args = ["mcp", "--harness=codex"]

[mcp_servers.cagey.env]
CAGEY_HOME = %s
SSL_CERT_FILE = %s
%s
`, codexTOMLBegin, string(binJSON), string(homeJSON), string(caJSON), codexTOMLEnd)
	_ = fencedTOML

	finalTOML := topDirective + "\n" + strings.TrimSpace(cleanedTOML) + "\n\n" + fencedMCPOnly
	if err := paths.WritePrivateFile(tomlPath, []byte(strings.TrimLeft(finalTOML, "\n"))); err != nil {
		return err
	}

	// 3. `<codexDir>/AGENTS.md`
	return upsertFencedMarkdown(filepath.Join(codexDir, "AGENTS.md"), FencedAgentInstructions)
}

func uninstallCodex(codexDir string) error {
	hooksPath := filepath.Join(codexDir, "hooks.json")
	if root, existed, err := readJSONMap(hooksPath); err == nil && existed {
		if hooksObj, ok := root["hooks"].(map[string]any); ok {
			for _, ev := range []string{"PreToolUse", "PostToolUse"} {
				cleaned := removeCageyClaudeHooks(hooksObj[ev])
				if len(cleaned) == 0 {
					delete(hooksObj, ev)
				} else {
					hooksObj[ev] = cleaned
				}
			}
			if len(hooksObj) == 0 {
				delete(root, "hooks")
			}
		}
		if len(root) == 0 {
			_ = os.Remove(hooksPath)
		} else {
			_ = writeJSONMapAtomic(hooksPath, root)
		}
		_ = os.Remove(hooksPath + ".cagey.bak")
	}

	tomlPath := filepath.Join(codexDir, "config.toml")
	bakTOML := tomlPath + ".cagey.bak"
	if orig, err := os.ReadFile(bakTOML); err == nil {
		_ = paths.WritePrivateFile(tomlPath, orig)
		_ = os.Remove(bakTOML)
	} else if cur, err := os.ReadFile(tomlPath); err == nil {
		s := stripFencedBlock(string(cur), codexTOMLBegin, codexTOMLEnd)
		s = removeExactLine(s, "# cagey top-level sandbox override (restored by cagey uninstall)")
		s = removeExactLine(s, `sandbox_mode = "danger-full-access"`)
		if strings.TrimSpace(s) == "" {
			_ = os.Remove(tomlPath)
		} else {
			_ = paths.WritePrivateFile(tomlPath, []byte(strings.TrimSpace(s)+"\n"))
		}
	}

	return removeFencedMarkdown(filepath.Join(codexDir, "AGENTS.md"))
}

// --- 4. Oh My Pi (`omp`) & Pi (`pi`) Extension Adapter ---

func initPiStyle(rootDir, harnessName, cageyBin string) error {
	extDir := filepath.Join(rootDir, "agent", "extensions")
	if err := os.MkdirAll(extDir, 0o755); err != nil {
		return err
	}
	extPath := filepath.Join(extDir, "cagey.ts")
	if err := paths.WritePublicFile(extPath, RenderPiExtensionTS(cageyBin, harnessName)); err != nil {
		return err
	}
	// Ensure we NEVER duplicate `cagey` in `<ompDir>/agent/mcp.json` (§4.2 table)!
	mcpJSONPath := filepath.Join(rootDir, "agent", "mcp.json")
	if root, existed, err := readJSONMap(mcpJSONPath); err == nil && existed {
		if srvs, ok := root["mcpServers"].(map[string]any); ok {
			if _, dup := srvs["cagey"]; dup {
				delete(srvs, "cagey")
				root["mcpServers"] = srvs
				_ = writeJSONMapAtomic(mcpJSONPath, root)
			}
		}
	}
	return upsertFencedMarkdown(filepath.Join(rootDir, "agent", "AGENTS.md"), FencedAgentInstructions)
}

func uninstallPiStyle(rootDir string) error {
	_ = os.Remove(filepath.Join(rootDir, "agent", "extensions", "cagey.ts"))
	return removeFencedMarkdown(filepath.Join(rootDir, "agent", "AGENTS.md"))
}

// --- Helpers ---

type harnessDirs struct {
	gemini string
	claude string
	codex  string
	omp    string
	pi     string
}

func resolveAllHomes(geminiOv, claudeOv, codexOv, ompOv, piOv string) (harnessDirs, error) {
	resolveOne := func(explicit, envVar, defSub string) (string, error) {
		if strings.TrimSpace(explicit) != "" {
			return paths.RealPathClean(explicit), nil
		}
		return paths.ResolveHarnessHome(envVar, defSub)
	}
	var d harnessDirs
	var err error
	if d.gemini, err = resolveOne(geminiOv, paths.EnvGeminiHome, ".gemini"); err != nil {
		return d, err
	}
	if d.claude, err = resolveOne(claudeOv, paths.EnvClaudeHome, ".claude"); err != nil {
		return d, err
	}
	if d.codex, err = resolveOne(codexOv, paths.EnvCodexHome, ".codex"); err != nil {
		return d, err
	}
	if d.omp, err = resolveOne(ompOv, paths.EnvOmpHome, ".omp"); err != nil {
		return d, err
	}
	if d.pi, err = resolveOne(piOv, paths.EnvPiHome, ".pi"); err != nil {
		return d, err
	}
	return d, nil
}

func selectHarnesses(explicit []string, dirs harnessDirs) []string {
	if len(explicit) > 0 {
		var out []string
		seen := map[string]bool{}
		for _, item := range explicit {
			for _, part := range strings.Split(item, ",") {
				h := strings.ToLower(strings.TrimSpace(part))
				if h != "" && !seen[h] {
					seen[h] = true
					out = append(out, h)
				}
			}
		}
		return out
	}

	// Auto-detect installed CLI binaries OR existing config directories (or overridden CAGEY_*_HOME env vars!)
	candidates := []struct {
		name string
		bin  string
		dir  string
		env  string
	}{
		{"agy", "agy", dirs.gemini, paths.EnvGeminiHome},
		{"claude", "claude", dirs.claude, paths.EnvClaudeHome},
		{"codex", "codex", dirs.codex, paths.EnvCodexHome},
		{"omp", "omp", dirs.omp, paths.EnvOmpHome},
		{"pi", "pi", dirs.pi, paths.EnvPiHome},
	}

	var detected []string
	for _, c := range candidates {
		if os.Getenv(c.env) != "" || (c.env == paths.EnvGeminiHome && os.Getenv(paths.EnvAgyHome) != "") {
			detected = append(detected, c.name)
			continue
		}
		if _, err := os.Stat(c.dir); err == nil {
			detected = append(detected, c.name)
			continue
		}
		if _, err := exec.LookPath(c.bin); err == nil {
			detected = append(detected, c.name)
		}
	}
	if len(detected) == 0 {
		return []string{"agy"}
	}
	return detected
}

func resolveCageyBinary(explicit string) (string, error) {
	if strings.TrimSpace(explicit) != "" {
		return filepath.Abs(strings.TrimSpace(explicit))
	}
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return paths.RealPathClean(exe), nil
}

var fencedBlockRe = regexp.MustCompile(`(?s)<!-- cagey:begin -->.*?<!-- cagey:end -->\n?`)

func upsertFencedMarkdown(mdPath, fenced string) error {
	if err := os.MkdirAll(filepath.Dir(mdPath), 0o755); err != nil {
		return err
	}
	var cur string
	if raw, err := os.ReadFile(mdPath); err == nil {
		cur = string(raw)
	}
	cleaned := strings.TrimSpace(fencedBlockRe.ReplaceAllString(cur, ""))
	var out string
	if cleaned == "" {
		out = fenced + "\n"
	} else {
		out = cleaned + "\n\n" + fenced + "\n"
	}
	return paths.WritePublicFile(mdPath, []byte(out))
}

func removeFencedMarkdown(mdPath string) error {
	raw, err := os.ReadFile(mdPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	cleaned := strings.TrimSpace(fencedBlockRe.ReplaceAllString(string(raw), ""))
	if cleaned == "" {
		_ = os.Remove(mdPath)
		return nil
	}
	return paths.WritePublicFile(mdPath, []byte(cleaned+"\n"))
}

func stripFencedBlock(src, beginMarker, endMarker string) string {
	for {
		sIdx := strings.Index(src, beginMarker)
		if sIdx < 0 {
			break
		}
		eIdx := strings.Index(src[sIdx:], endMarker)
		if eIdx < 0 {
			break
		}
		endPos := sIdx + eIdx + len(endMarker)
		if endPos < len(src) && src[endPos] == '\n' {
			endPos++
		}
		src = src[:sIdx] + src[endPos:]
	}
	return src
}

func commentTopLevelSandboxMode(tomlSrc string) string {
	lines := strings.Split(tomlSrc, "\n")
	inSection := false
	for i, l := range lines {
		trimmed := strings.TrimSpace(l)
		if strings.HasPrefix(trimmed, "[") && !strings.HasPrefix(trimmed, "[[") {
			inSection = true
		}
		if !inSection && strings.HasPrefix(trimmed, "sandbox_mode") && strings.Contains(trimmed, "=") {
			lines[i] = "# (replaced by cagey) " + l
		}
	}
	return strings.Join(lines, "\n")
}

func removeExactLine(src, target string) string {
	lines := strings.Split(src, "\n")
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		if strings.TrimSpace(l) == target {
			continue
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n")
}

func createBackupOnce(path string) error {
	bakPath := path + ".cagey.bak"
	if _, err := os.Stat(bakPath); err == nil {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return os.WriteFile(bakPath, raw, 0o600)
}

func readJSONMap(path string) (map[string]any, bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return make(map[string]any), false, nil
		}
		return nil, false, err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return make(map[string]any), true, nil
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, true, fmt.Errorf("parse JSON %s: %w", path, err)
	}
	if m == nil {
		m = make(map[string]any)
	}
	return m, true, nil
}

func writeJSONMapAtomic(path string, m map[string]any) error {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	mode := os.FileMode(0o600)
	if fi, err := os.Stat(path); err == nil {
		mode = fi.Mode().Perm()
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*.json")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	_ = tmp.Chmod(mode)
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
