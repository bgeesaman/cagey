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
		Layout:      layout,
		DefaultMode: ModeFailFast,
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	defer eng.Close()

	// Default zero-trust fail-fast denies unlisted hosts
	dec := eng.EvaluateL7(EvalInput{
		Harness:   "agy",
		Workspace: wsA,
		Host:      "api.github.com",
		Port:      443,
		Method:    "GET",
		Path:      "/repos/foo/bar",
	})
	if dec.Action != ActionDeny || dec.DecisionSource != "mode:fail-fast" {
		t.Fatalf("expected fail-fast deny, got %#v", dec)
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

	eng, err := NewEngine(EngineOptions{Layout: layout, DefaultMode: ModeFailFast})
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
