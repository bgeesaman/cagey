package daemon

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bgeesaman/cagey/internal/trust"
)

func makeOpenSSHHashedToken(salt []byte, host string) string {
	mac := hmac.New(sha1.New, salt)
	_, _ = mac.Write([]byte(host))
	return fmt.Sprintf("|1|%s|%s",
		base64.StdEncoding.EncodeToString(salt),
		base64.StdEncoding.EncodeToString(mac.Sum(nil)),
	)
}

func TestProjectKnownHostsPlainHashedAndIsolation(t *testing.T) {
	tmp := t.TempDir()
	fakeHome := filepath.Join(tmp, "home")
	sshDir := filepath.Join(fakeHome, ".ssh")
	ws := filepath.Join(tmp, "repo")
	pubDir := filepath.Join(tmp, "pub")

	for _, d := range []string{sshDir, ws, pubDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// Initialize git repo in ws with an SSH origin remote (`git@github.com:bgeesaman/cagey.git`)
	if out, err := exec.Command("git", "-C", ws, "init").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v (%s)", err, string(out))
	}
	if out, err := exec.Command("git", "-C", ws, "remote", "add", "origin", "git@github.com:bgeesaman/cagey.git").CombinedOutput(); err != nil {
		t.Fatalf("git remote add: %v (%s)", err, string(out))
	}

	saltGitLab := []byte("01234567890123456789")
	hashedGitLab := makeOpenSSHHashedToken(saltGitLab, "gitlab.example.org")
	saltPrivate := []byte("abcdefghijklmnopqrst")
	hashedPrivate := makeOpenSSHHashedToken(saltPrivate, "bastion.internal.corp")

	knownHostsContent := strings.Join([]string{
		"# user known_hosts",
		"github.com,140.82.112.4 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
		hashedGitLab + " ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGitLabMockKeyMaterial12345",
		"[git.custom.dev]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICustomPortKeyMaterial67890",
		"prod-db.internal.corp ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISecretInternalHostMustNotLeak",
		hashedPrivate + " ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHashedInternalHostMustNotLeak",
	}, "\n") + "\n"

	if err := os.WriteFile(filepath.Join(sshDir, "known_hosts"), []byte(knownHostsContent), 0o600); err != nil {
		t.Fatal(err)
	}

	prof := trust.ProjectProfile{
		WorkspacePath: ws,
		SSHHosts: []trust.SSHHostGrant{
			{Host: "git.custom.dev", Port: 2222},
		},
		CredentialBindings: []trust.CredentialBinding{
			{Provider: "ssh", Hosts: []string{"gitlab.example.org"}},
		},
	}

	dst := projectKnownHosts(fakeHome, ws, pubDir, prof)
	if dst == "" {
		t.Fatal("expected non-empty projected known_hosts path")
	}
	projectedBytes, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("read projected known_hosts: %v", err)
	}
	projected := string(projectedBytes)

	for _, mustContain := range []string{
		"github.com,140.82.112.4 ssh-ed25519",
		hashedGitLab + " ssh-ed25519",
		"[git.custom.dev]:2222 ssh-ed25519",
	} {
		if !strings.Contains(projected, mustContain) {
			t.Errorf("expected projected known_hosts to contain %q, got:\n%s", mustContain, projected)
		}
	}
	for _, mustExclude := range []string{
		"prod-db.internal.corp",
		"ISecretInternalHostMustNotLeak",
		"IHashedInternalHostMustNotLeak",
	} {
		if strings.Contains(projected, mustExclude) {
			t.Errorf("projected known_hosts leaked unrelated host %q:\n%s", mustExclude, projected)
		}
	}
}

func TestProjectSafeGitCommitEnvProjectsGlobalExcludesFile(t *testing.T) {
	tmp := t.TempDir()
	fakeHome := filepath.Join(tmp, "home")
	gitCfgDir := filepath.Join(fakeHome, ".config", "git")
	ws := filepath.Join(tmp, "repo")
	pubDir := filepath.Join(tmp, "pub")

	for _, d := range []string{gitCfgDir, ws, pubDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := exec.Command("git", "-C", ws, "init").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v (%s)", err, string(out))
	}
	if err := os.WriteFile(filepath.Join(gitCfgDir, "ignore"), []byte(".DS_Store\n*.swp\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	t.Setenv("XDG_CONFIG_HOME", "")
	env := projectSafeGitCommitEnv(fakeHome, ws, pubDir, nil)
	gitGlobal := env["GIT_CONFIG_GLOBAL"]
	if gitGlobal == "" {
		t.Fatal("expected GIT_CONFIG_GLOBAL to be set")
	}
	cfgBytes, err := os.ReadFile(gitGlobal)
	if err != nil {
		t.Fatal(err)
	}
	wantExcludes := filepath.Join(pubDir, "gitignore_global")
	if !strings.Contains(string(cfgBytes), "excludesFile = "+wantExcludes) {
		t.Fatalf("expected gitconfig to point core.excludesFile to %s, got:\n%s", wantExcludes, string(cfgBytes))
	}
	igBytes, err := os.ReadFile(wantExcludes)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(igBytes), ".DS_Store") {
		t.Fatalf("expected projected gitignore_global to contain .DS_Store, got %q", string(igBytes))
	}
}
