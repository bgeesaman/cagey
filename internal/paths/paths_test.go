package paths

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLayoutIsolationAndPermissions(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv(EnvHome, tmp)

	layout, err := Resolve()
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if err := layout.EnsureDirs(); err != nil {
		t.Fatalf("EnsureDirs: %v", err)
	}
	if err := layout.EnsureConfigFile(); err != nil {
		t.Fatalf("EnsureConfigFile: %v", err)
	}

	fiPriv, err := os.Stat(layout.PrivateDir)
	if err != nil {
		t.Fatalf("stat private: %v", err)
	}
	if fiPriv.Mode().Perm() != 0o700 {
		t.Fatalf("private mode=%04o, want 0700", fiPriv.Mode().Perm())
	}

	fiCfg, err := os.Stat(layout.ConfigPath)
	if err != nil {
		t.Fatalf("stat config: %v", err)
	}
	if fiCfg.Mode().Perm() != 0o600 {
		t.Fatalf("config mode=%04o, want 0600", fiCfg.Mode().Perm())
	}

	cfg, err := LoadConfig(layout.ConfigPath)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Address != "127.0.0.1:11111" || cfg.DefaultProjectMode != "steady" || cfg.Bypass.DefaultMinutes != 5 {
		t.Fatalf("unexpected default config: %#v", cfg)
	}

	// Verify WorkspaceID symlink canonicalization
	realWS := filepath.Join(tmp, "My_Repo")
	if err := os.MkdirAll(realWS, 0o755); err != nil {
		t.Fatal(err)
	}
	linkWS := filepath.Join(tmp, "symlink-repo")
	if err := os.Symlink(realWS, linkWS); err != nil {
		t.Fatal(err)
	}
	id1, c1 := WorkspaceID(realWS)
	id2, c2 := WorkspaceID(linkWS)
	if id1 != id2 || c1 != c2 {
		t.Fatalf("WorkspaceID symlink mismatch: (%s, %s) vs (%s, %s)", id1, c1, id2, c2)
	}
	if !strings.HasPrefix(id1, "my_repo-") {
		t.Fatalf("unexpected WorkspaceID slug: %s", id1)
	}

	_, pubDir, tmpDir, err := layout.EnsureSessionDirs("conv-123/abc")
	if err != nil {
		t.Fatalf("EnsureSessionDirs: %v", err)
	}
	defer os.RemoveAll(tmpDir)
	fiPub, err := os.Stat(pubDir)
	if err != nil || fiPub.Mode().Perm() != 0o700 {
		t.Fatalf("session pubDir stat err=%v mode=%v", err, fiPub)
	}
}
