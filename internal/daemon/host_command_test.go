package daemon

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bgeesaman/cagey/internal/ipc"
	"github.com/bgeesaman/cagey/internal/paths"
	"github.com/bgeesaman/cagey/internal/trust"
)

func TestExecuteHostCommandRejectsEnvAndProxiedGit(t *testing.T) {
	tmp := t.TempDir()
	ws := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	layout, err := paths.NewLayout(filepath.Join(tmp, "cagey-home"))
	if err != nil {
		t.Fatalf("paths.NewLayout: %v", err)
	}
	eng, err := trust.NewEngine(trust.EngineOptions{Layout: layout})
	if err != nil {
		t.Fatalf("trust.NewEngine: %v", err)
	}
	t.Cleanup(func() { _ = eng.Close() })
	d := &Daemon{trustEng: eng}

	// 1. /usr/bin/env wrapper is always rejected before touching trust or prompting.
	_, err = d.ExecuteHostCommand(context.Background(), ipc.ExecuteHostCommandRequest{
		WorkspacePath: ws,
		Argv:          []string{"/usr/bin/env", "SSH_AUTH_SOCK=/tmp/agent.sock", "git", "commit", "-m", "hi"},
		Rationale:     "bypass ssh agent",
	})
	if err == nil || !strings.Contains(err.Error(), `wrapper "env" is rejected`) {
		t.Fatalf("expected env wrapper rejection, got: %v", err)
	}

	// 2. Without an SSH binding, git commit is NOT blocked by the SSH-binding guard
	//    (it reaches the unapproved error instead).
	_, err = d.ExecuteHostCommand(context.Background(), ipc.ExecuteHostCommandRequest{
		WorkspacePath: ws,
		Argv:          []string{"git", "-C", ws, "commit", "-m", "hi"},
		Rationale:     "commit without ssh binding",
	})
	if err == nil || strings.Contains(err.Error(), "SSH credential binding") {
		t.Fatalf("expected non-SSH-guard error when unbound, got: %v", err)
	}

	// 3. Once an SSH credential binding is active on the workspace, git commit/push/tag
	//    are rejected so agents use cagey's sandboxed ssh-agent proxy and tap HUD.
	if _, err := eng.AddProjectCredentialBinding(ws, trust.CredentialBinding{
		Provider: "ssh",
		Hosts:    []string{"github.com"},
	}); err != nil {
		t.Fatalf("AddProjectCredentialBinding: %v", err)
	}

	for _, argv := range [][]string{
		{"git", "commit", "-m", "hi"},
		{"/usr/bin/git", "-C", ws, "-c", "user.name=test", "push", "origin", "main"},
		{"git", "tag", "-s", "v1.0.0"},
	} {
		_, err = d.ExecuteHostCommand(context.Background(), ipc.ExecuteHostCommandRequest{
			WorkspacePath: ws,
			Argv:          argv,
			Rationale:     "should use sandbox ssh proxy",
		})
		if err == nil || !strings.Contains(err.Error(), "SSH credential binding is active") {
			t.Fatalf("expected SSH-binding rejection for %v, got: %v", argv, err)
		}
	}

	// 4. Non-proxied git subcommands (e.g. status) are not blocked by the SSH guard.
	_, err = d.ExecuteHostCommand(context.Background(), ipc.ExecuteHostCommandRequest{
		WorkspacePath: ws,
		Argv:          []string{"git", "status"},
		Rationale:     "status",
	})
	if err == nil || strings.Contains(err.Error(), "SSH credential binding is active") {
		t.Fatalf("expected git status not to hit SSH guard, got: %v", err)
	}
}
