package trust

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/bgeesaman/cagey/internal/paths"
)

func TestProjectTrustLifecycleAndIsolation(t *testing.T) {
	tmp := t.TempDir()
	layout, err := paths.NewLayout(filepath.Join(tmp, "cagey-home"))
	if err != nil {
		t.Fatal(err)
	}
	wsA := filepath.Join(tmp, "repo-a")
	wsB := filepath.Join(tmp, "repo-b")
	cacheDir := filepath.Join(tmp, "go-cache")
	for _, d := range []string{wsA, wsB, cacheDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	eng, err := NewEngine(EngineOptions{
		Layout:             layout,
		DefaultProjectMode: ProjectModeSteady,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	defer eng.Close()

	// Default steady mode denies unlisted hosts immediately
	dec := eng.EvaluateL7(EvalInput{
		Harness:   "agy",
		Workspace: wsA,
		Host:      "api.github.com",
		Port:      443,
		Method:    "GET",
		Path:      "/repos/foo/bar",
	})
	if dec.Action != ActionDeny || dec.DecisionSource != "mode:steady" {
		t.Fatalf("expected steady deny, got %#v", dec)
	}

	// Grant network rule to wsA -> wsA allowed across harnesses, wsB still denied!
	rule, err := eng.AddProjectNetworkRule(wsA, Rule{
		Action: ActionAllow,
		Match: RuleMatch{
			Host:    "api.github.com",
			Methods: []string{"GET"},
			Path:    "/repos/**",
		},
		Rationale: "fetch repo metadata",
	})
	if err != nil {
		t.Fatalf("AddProjectNetworkRule: %v", err)
	}

	decClaudeA := eng.EvaluateL7(EvalInput{
		Harness:   "claude",
		Workspace: wsA,
		Host:      "api.github.com",
		Port:      443,
		Method:    "GET",
		Path:      "/repos/foo/bar",
	})
	if decClaudeA.Action != ActionAllow {
		t.Fatalf("expected allow for wsA across claude, got %#v", decClaudeA)
	}

	decB := eng.EvaluateL7(EvalInput{
		Harness:   "claude",
		Workspace: wsB,
		Host:      "api.github.com",
		Port:      443,
		Method:    "GET",
		Path:      "/repos/foo/bar",
	})
	if decB.Action != ActionDeny {
		t.Fatalf("expected wsB to stay zero-trust denied, got %#v", decB)
	}

	// Add all other categories to wsA
	mnt, err := eng.AddProjectMount(wsA, cacheDir, "read-write", "go build cache")
	if err != nil {
		t.Fatalf("AddProjectMount: %v", err)
	}
	lh, err := eng.SetProjectLocalhost(wsA, "ephemeral-test", nil, "go test loopback")
	if err != nil {
		t.Fatalf("SetProjectLocalhost: %v", err)
	}
	envG, err := eng.AddProjectDotenvDirect(wsA, ".env.test", "direct-read", "test fixtures")
	if err != nil {
		t.Fatalf("AddProjectDotenvDirect: %v", err)
	}
	mcpG, err := eng.AddProjectMCPTool(wsA, "github:get_issue", "read issues")
	if err != nil {
		t.Fatalf("AddProjectMCPTool: %v", err)
	}
	credG, err := eng.AddProjectCredentialBinding(wsA, CredentialBinding{
		Provider: "gh",
		Profile:  "default",
		Hosts:    []string{"api.github.com"},
	})
	if err != nil {
		t.Fatalf("AddProjectCredentialBinding: %v", err)
	}
	hcOnce, err := eng.AddHostCommandGrant(wsA, []string{"docker", "ps"}, wsA, "once", "inspect containers")
	if err != nil {
		t.Fatalf("AddHostCommandGrant: %v", err)
	}

	// Promote once -> workspace and reload from disk
	if _, err := eng.SetHostCommandLifetime(wsA, hcOnce.ID, "workspace"); err != nil {
		t.Fatalf("SetHostCommandLifetime: %v", err)
	}

	eng2, err := NewEngine(EngineOptions{Layout: layout})
	if err != nil {
		t.Fatalf("NewEngine reload: %v", err)
	}
	defer eng2.Close()

	prof := eng2.GetProjectProfile(wsA)
	if len(prof.NetworkRules) != 1 || len(prof.FilesystemMounts) != 1 || prof.Localhost == nil ||
		len(prof.DotenvPolicy.DirectFiles) != 1 || len(prof.AllowedMCPTools) != 1 ||
		len(prof.CredentialBindings) != 1 || len(prof.HostCommands) != 1 {
		t.Fatalf("reloaded profile incomplete: %#v", prof)
	}
	if !eng2.IsProjectMCPToolAllowed(wsA, "github", "get_issue") || eng2.IsProjectMCPToolAllowed(wsA, "github", "delete_repo") {
		t.Fatalf("unexpected MCP allowlist check")
	}

	// Revoke each grant by ID
	for _, id := range []string{rule.ID, mnt.ID, lh.ID, envG.ID, mcpG.ID, credG.ID, hcOnce.ID} {
		if _, err := eng2.RevokeProjectGrant(wsA, id); err != nil {
			t.Fatalf("RevokeProjectGrant(%s): %v", id, err)
		}
	}

	// Reset project
	if err := eng2.ResetProject(wsA); err != nil {
		t.Fatalf("ResetProject: %v", err)
	}
	profAfter := eng2.GetProjectProfile(wsA)
	if len(profAfter.NetworkRules) != 0 || profAfter.Localhost != nil {
		t.Fatalf("expected empty zero-trust profile after ResetProject, got %#v", profAfter)
	}
}

func TestAdditiveCredentialBindingHostUnionAndEphemeralSessionGrants(t *testing.T) {
	tmp := t.TempDir()
	layout, err := paths.NewLayout(filepath.Join(tmp, "cagey-home"))
	if err != nil {
		t.Fatal(err)
	}
	wsA := filepath.Join(tmp, "repo-additive")
	wsB := filepath.Join(tmp, "repo-ephemeral")
	for _, d := range []string{wsA, wsB} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	eng, err := NewEngine(EngineOptions{Layout: layout, DefaultProjectMode: ProjectModeSteady})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	first, err := eng.AddProjectCredentialBinding(wsA, CredentialBinding{
		Provider:  "gcloud",
		Profile:   "default",
		Hosts:     []string{"cloudresourcemanager.googleapis.com", "run.googleapis.com"},
		Rationale: "list GCP projects and Cloud Run services",
	})
	if err != nil {
		t.Fatalf("first AddProjectCredentialBinding: %v", err)
	}
	second, err := eng.AddProjectCredentialBinding(wsA, CredentialBinding{
		Provider:  "gcloud",
		Profile:   "default",
		Hosts:     []string{"cloudscheduler.googleapis.com", "run.googleapis.com"},
		Rationale: "add Cloud Scheduler API",
	})
	if err != nil {
		t.Fatalf("second AddProjectCredentialBinding: %v", err)
	}
	if second.ID != first.ID {
		t.Fatalf("expected additive merge to keep grant ID %s, got %s", first.ID, second.ID)
	}
	want := []string{
		"cloudresourcemanager.googleapis.com",
		"run.googleapis.com",
		"cloudscheduler.googleapis.com",
	}
	if len(second.Hosts) != len(want) {
		t.Fatalf("expected unioned hosts %v, got %v", want, second.Hosts)
	}
	for i := range want {
		if second.Hosts[i] != want[i] {
			t.Fatalf("host[%d] = %q, want %q (all=%v)", i, second.Hosts[i], want[i], second.Hosts)
		}
	}

	// Reload from YAML on disk to confirm additive union persisted cleanly
	reloaded, err := NewEngine(EngineOptions{Layout: layout})
	if err != nil {
		t.Fatal(err)
	}
	defer reloaded.Close()
	gotBindings := reloaded.GetProjectProfile(wsA).CredentialBindings
	if len(gotBindings) != 1 || len(gotBindings[0].Hosts) != 3 {
		t.Fatalf("expected 1 persisted binding with 3 unioned hosts, got %#v", gotBindings)
	}

	// Ephemeral session credential binding works in memory without writing projects/<wsB>.yaml to disk!
	if _, err := eng.AddEphemeralCredentialBinding(wsB, CredentialBinding{
		Provider: "gcloud",
		Profile:  "default",
		Hosts:    []string{"storage.googleapis.com"},
	}); err != nil {
		t.Fatalf("AddEphemeralCredentialBinding: %v", err)
	}
	if len(eng.GetProjectProfile(wsB).CredentialBindings) != 1 {
		t.Fatalf("expected active ephemeral credential binding in memory")
	}
	projFileB, _, _ := layout.ProjectFilePath(wsB)
	if _, err := os.Stat(projFileB); !os.IsNotExist(err) {
		t.Fatalf("ephemeral session grant must NOT write %s to disk", projFileB)
	}
}

func TestGlobalAndProjectModesPrecedenceAndInheritance(t *testing.T) {
	tmp := t.TempDir()
	layout, err := paths.NewLayout(filepath.Join(tmp, "cagey-home"))
	if err != nil {
		t.Fatal(err)
	}
	monorepo := filepath.Join(tmp, "acme")
	subA := filepath.Join(monorepo, "service-a")
	subB := filepath.Join(monorepo, "service-b")
	otherRepo := filepath.Join(tmp, "other")
	for _, d := range []string{monorepo, subA, subB, otherRepo} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	eng, err := NewEngine(EngineOptions{
		Layout:             layout,
		DefaultProjectMode: ProjectModeSteady,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	if gm, _ := eng.CurrentGlobalMode(); gm != GlobalModeActive {
		t.Fatalf("expected global active at boot, got %s", gm)
	}

	// 1. Put monorepo in learning; subA (unset) inherits learning while otherRepo stays steady.
	if _, err := eng.SetProjectMode(monorepo, ProjectModeLearning); err != nil {
		t.Fatalf("SetProjectMode learning: %v", err)
	}
	decSubA := eng.EvaluateL7(EvalInput{Workspace: subA, Host: "registry.npmjs.org", Port: 443, Method: "GET", Path: "/pkg"})
	if decSubA.Action != ActionAsk || decSubA.Mode != ProjectModeLearning {
		t.Fatalf("expected subA to inherit learning ask, got %#v", decSubA)
	}
	decOther := eng.EvaluateL7(EvalInput{Workspace: otherRepo, Host: "registry.npmjs.org", Port: 443, Method: "GET", Path: "/pkg"})
	if decOther.Action != ActionDeny || decOther.DecisionSource != "mode:steady" {
		t.Fatalf("expected otherRepo to stay steady deny, got %#v", decOther)
	}

	// 2. subB explicitly overrides parent learning with steady.
	if _, err := eng.SetProjectMode(subB, ProjectModeSteady); err != nil {
		t.Fatalf("SetProjectMode subB steady: %v", err)
	}
	decSubB := eng.EvaluateL7(EvalInput{Workspace: subB, Host: "registry.npmjs.org", Port: 443, Method: "GET", Path: "/pkg"})
	if decSubB.Action != ActionDeny || decSubB.DecisionSource != "mode:steady" {
		t.Fatalf("expected subB explicit steady to win over parent learning, got %#v", decSubB)
	}

	// 3. Parent lockdown always wins over subfolders (even subB which had explicit steady), and blocks relaxing subB.
	if _, err := eng.AddProjectNetworkRule(subB, Rule{Action: ActionAllow, Match: RuleMatch{Host: "api.github.com"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.SetProjectMode(monorepo, ProjectModeLockdown); err != nil {
		t.Fatalf("SetProjectMode monorepo lockdown: %v", err)
	}
	decLocked := eng.EvaluateL7(EvalInput{Workspace: subB, Host: "api.github.com", Port: 443, Method: "GET", Path: "/"})
	if decLocked.Action != ActionDeny || decLocked.DecisionSource != "mode:project-lockdown" {
		t.Fatalf("expected parent lockdown to block approved rule in subB, got %#v", decLocked)
	}
	if locked, src := eng.IsLockedDown(subA); !locked || src != "mode:project-lockdown" {
		t.Fatalf("expected IsLockedDown(subA)=true, got %v %q", locked, src)
	}
	if _, err := eng.SetProjectMode(subB, ProjectModeLearning); err == nil {
		t.Fatalf("expected error unlocking subfolder while parent is in lockdown")
	}
	if _, err := eng.SetProjectBypass(subB, 0); err == nil {
		t.Fatalf("expected error bypassing subfolder while parent is in lockdown")
	}

	// 4. Per-project bypass allows unlisted traffic for otherRepo only and never persists to YAML.
	if _, err := eng.SetProjectBypass(otherRepo, 0); err != nil {
		t.Fatalf("SetProjectBypass: %v", err)
	}
	decBypassOther := eng.EvaluateL7(EvalInput{Workspace: otherRepo, Host: "example.org", Port: 443, Method: "GET", Path: "/"})
	if decBypassOther.Action != ActionAllow || decBypassOther.DecisionSource != "mode:project-bypass" {
		t.Fatalf("expected project bypass allow on otherRepo, got %#v", decBypassOther)
	}
	// Monorepo is still locked down!
	if locked, _ := eng.IsLockedDown(monorepo); !locked {
		t.Fatalf("expected monorepo to remain locked down while otherRepo is bypassed")
	}

	// 5. Global bypass overrides project lockdown; Global lockdown overrides project bypass.
	eng.SetGlobalBypass(0)
	decGlobalBypass := eng.EvaluateL7(EvalInput{Workspace: monorepo, Host: "example.org", Port: 443, Method: "GET", Path: "/"})
	if decGlobalBypass.Action != ActionAllow || decGlobalBypass.DecisionSource != "mode:global-bypass" {
		t.Fatalf("expected global bypass to override project lockdown, got %#v", decGlobalBypass)
	}
	if err := eng.SetGlobalMode(GlobalModeLockdown); err != nil {
		t.Fatalf("SetGlobalMode lockdown: %v", err)
	}
	decGlobalLock := eng.EvaluateL7(EvalInput{Workspace: otherRepo, Host: "example.org", Port: 443, Method: "GET", Path: "/"})
	if decGlobalLock.Action != ActionDeny || decGlobalLock.DecisionSource != "mode:global-lockdown" {
		t.Fatalf("expected global lockdown to override project bypass, got %#v", decGlobalLock)
	}

	// 6. Daemon restart: global resets to active, bypasses are gone, persisted project lockdown survives.
	reloaded, err := NewEngine(EngineOptions{Layout: layout, DefaultProjectMode: ProjectModeSteady})
	if err != nil {
		t.Fatal(err)
	}
	defer reloaded.Close()
	if gm, _ := reloaded.CurrentGlobalMode(); gm != GlobalModeActive {
		t.Fatalf("expected global active after restart, got %s", gm)
	}
	if _, effOther, _ := reloaded.ProjectModeStatus(otherRepo); effOther != ProjectModeSteady {
		t.Fatalf("expected otherRepo bypass not to persist across restart, got %s", effOther)
	}
	if cfgMono, effMono, _ := reloaded.ProjectModeStatus(monorepo); cfgMono != ProjectModeLockdown || effMono != ProjectModeLockdown {
		t.Fatalf("expected monorepo lockdown to persist across restart, got cfg=%s eff=%s", cfgMono, effMono)
	}
}

func TestSessionScopedEphemeralRuleIsolationAndRevoke(t *testing.T) {
	home := t.TempDir()
	layout, err := paths.NewLayout(filepath.Join(home, "cagey"))
	if err != nil {
		t.Fatal(err)
	}

	eng, err := NewEngine(EngineOptions{
		Layout:             layout,
		DefaultProjectMode: ProjectModeSteady,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	ws := filepath.Join(home, "code")
	_ = os.MkdirAll(ws, 0o755)

	eph, err := eng.AddEphemeralRule(Rule{
		Action: ActionAllow,
		Scope: RuleScope{
			Type:       ScopeSession,
			Workspace:  ws,
			SessionKey: "omp:conv:sess-1",
		},
		Match: RuleMatch{
			Host:    "example.com",
			Methods: []string{"GET"},
			Path:    "/**",
		},
	})
	if err != nil {
		t.Fatalf("AddEphemeralRule: %v", err)
	}

	// Session 1 in ~/code is allowed.
	dec1 := eng.EvaluateL7(EvalInput{
		Harness:    "omp",
		Workspace:  ws,
		SessionKey: "omp:conv:sess-1",
		Host:       "example.com",
		Port:       80,
		Method:     "GET",
		Path:       "/",
	})
	if dec1.Action != ActionAllow || dec1.MatchedRuleID != eph.ID {
		t.Fatalf("expected sess-1 to be allowed by %s, got %#v", eph.ID, dec1)
	}

	// Session 2 in the SAME ~/code workspace must be blocked!
	dec2 := eng.EvaluateL7(EvalInput{
		Harness:    "omp",
		Workspace:  ws,
		SessionKey: "omp:conv:sess-2",
		Host:       "example.com",
		Port:       80,
		Method:     "GET",
		Path:       "/",
	})
	if dec2.Action != ActionDeny {
		t.Fatalf("expected sess-2 in same workspace to be blocked, got %#v", dec2)
	}

	// Revoking via RevokeProjectGrant works even when ~/code has no persistent YAML profile on disk.
	cat, err := eng.RevokeProjectGrant(ws, eph.ID)
	if err != nil || cat != "network_rule" {
		t.Fatalf("RevokeProjectGrant(%s): cat=%q err=%v", eph.ID, cat, err)
	}

	dec1After := eng.EvaluateL7(EvalInput{
		Harness:    "omp",
		Workspace:  ws,
		SessionKey: "omp:conv:sess-1",
		Host:       "example.com",
		Port:       80,
		Method:     "GET",
		Path:       "/",
	})
	if dec1After.Action != ActionDeny {
		t.Fatalf("expected sess-1 to be blocked after RevokeProjectGrant, got %#v", dec1After)
	}
}
