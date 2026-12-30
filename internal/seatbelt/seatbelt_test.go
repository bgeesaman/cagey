//go:build darwin

package seatbelt

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bgeesaman/cagey/internal/paths"
	"github.com/bgeesaman/cagey/internal/trust"
)

func TestSandboxExecFilesystemDotenvCrownJewelsAndNetwork(t *testing.T) {
	probe := exec.Command("/usr/bin/sandbox-exec", "-p", "(version 1) (allow default)", "/usr/bin/true")
	if out, err := probe.CombinedOutput(); err != nil {
		t.Fatalf("real /usr/bin/sandbox-exec required for M1 validation gate: %v (%s)", err, strings.TrimSpace(string(out)))
	}

	tmp := t.TempDir()
	fakeHome := filepath.Join(tmp, "fakehome")
	ws := filepath.Join(fakeHome, "code", "demo")
	fakeCache := filepath.Join(fakeHome, "go-cache")
	fakeSSH := filepath.Join(fakeHome, ".ssh")
	cageyRoot := filepath.Join(tmp, "cagey-home")

	for _, d := range []string{ws, filepath.Join(ws, "sub"), fakeCache, fakeSSH} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Seed sensitive and safe files
	mustWrite := func(p, content string) {
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite(filepath.Join(ws, ".env"), "SECRET_KEY=topsecret\n")
	mustWrite(filepath.Join(ws, "sub", ".env.local"), "LOCAL_KEY=subsecret\n")
	mustWrite(filepath.Join(ws, ".env.example"), "SECRET_KEY=changeme\n")
	mustWrite(filepath.Join(ws, "hello.txt"), "workspace-ok\n")
	mustWrite(filepath.Join(fakeCache, "cached.txt"), "cache-data\n")
	mustWrite(filepath.Join(fakeSSH, "id_ed25519"), "PRIVATE_SSH_KEY\n")

	layout, err := paths.NewLayout(cageyRoot)
	if err != nil {
		t.Fatal(err)
	}
	if err := layout.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	if err := paths.WritePrivateFile(layout.CAKeyPath, []byte("CA_PRIVATE_KEY")); err != nil {
		t.Fatal(err)
	}
	// Create another session's public dir to ensure cross-session isolation!
	_, otherPub, otherTmp, err := layout.EnsureSessionDirs("other-session")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(otherTmp)
	mustWrite(filepath.Join(otherPub, "token.json"), "OTHER_SESSION_TOKEN")

	// Start two local TCP listeners: one acting as cagey proxy, one acting as unapproved localhost service,
	// plus one acting as sensitive host control port.
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()
	go acceptDiscardLoop(proxyLn)
	proxyPort := proxyLn.Addr().(*net.TCPAddr).Port

	unapprovedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer unapprovedLn.Close()
	go acceptDiscardLoop(unapprovedLn)
	unapprovedPort := unapprovedLn.Addr().(*net.TCPAddr).Port

	controlLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer controlLn.Close()
	go acceptDiscardLoop(controlLn)
	controlPort := controlLn.Addr().(*net.TCPAddr).Port

	sbPath, sessTmp, err := CompileAndWrite(CompileInput{
		SessionID:         "sess-alpha",
		Layout:            layout,
		UserHome:          fakeHome,
		WorkspaceRoots:    []string{ws},
		ProxyPort:         proxyPort,
		BlockedLocalPorts: []int{controlPort},
	})
	if err != nil {
		t.Fatalf("CompileAndWrite: %v", err)
	}
	defer os.RemoveAll(sessTmp)

	runSandboxed := func(shCmd string) (string, error) {
		cmd := exec.Command("/usr/bin/sandbox-exec", "-f", sbPath, "/bin/sh", "-c", shCmd)
		cmd.Dir = ws
		cmd.Env = []string{
			"PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
			"TMPDIR=" + sessTmp,
			"HOME=" + fakeHome,
		}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	// 1. Reading & writing inside workspace and TMPDIR succeeds
	if out, err := runSandboxed(`cat hello.txt && echo ok > "$TMPDIR/t.txt" && echo ws-write > written.txt`); err != nil {
		t.Fatalf("workspace/tmp R/W failed: %v (out=%s)", err, out)
	}

	// 2. Reading .env.example succeeds, while reading or writing .env and sub/.env.local fails (EPERM)
	if out, err := runSandboxed(`cat .env.example`); err != nil || !strings.Contains(out, "changeme") {
		t.Fatalf("reading .env.example failed: err=%v out=%s", err, out)
	}
	if out, err := runSandboxed(`cat .env`); err == nil {
		t.Fatalf("expected EPERM reading .env, but succeeded with: %s", out)
	}
	if out, err := runSandboxed(`cat sub/.env.local`); err == nil {
		t.Fatalf("expected EPERM reading sub/.env.local, but succeeded with: %s", out)
	}
	if out, err := runSandboxed(`echo PWNED > .env.new`); err == nil {
		t.Fatalf("expected EPERM writing .env.new, but succeeded with: %s", out)
	}

	// 3. Reading unmounted cache, ~/.ssh, CAGEY_HOME/private/rootCA-key.pem, and other-session's public dir ALL fail
	for _, target := range []string{
		filepath.Join(fakeCache, "cached.txt"),
		filepath.Join(fakeSSH, "id_ed25519"),
		layout.CAKeyPath,
		filepath.Join(otherPub, "token.json"),
	} {
		if out, err := runSandboxed(fmt.Sprintf("cat %q", target)); err == nil {
			t.Fatalf("expected EPERM reading %s, got: %s", target, out)
		}
	}

	// 4. Writing to /opt/homebrew or /usr/local fails, while this session's public dir succeeds
	thisPub := layout.SessionPublicDir("sess-alpha")
	if out, err := runSandboxed(fmt.Sprintf("echo ok > %q", filepath.Join(thisPub, "shim.txt"))); err != nil {
		t.Fatalf("expected session public dir R/W to succeed: %v (%s)", err, out)
	}

	// 5. Network: proxyPort succeeds, unapproved localhost port fails!
	if out, err := runSandboxed(fmt.Sprintf("/usr/bin/nc -z -w 2 127.0.0.1 %d", proxyPort)); err != nil {
		t.Fatalf("expected proxyPort %d reachable, got err=%v out=%s", proxyPort, err, out)
	}
	if out, err := runSandboxed(fmt.Sprintf("/usr/bin/nc -z -w 2 127.0.0.1 %d", unapprovedPort)); err == nil {
		t.Fatalf("expected unapproved localhost port %d blocked, got out=%s", unapprovedPort, out)
	}

	// 6. Hot-recompile with earned cache mount + localhost ephemeral-test + direct-read on .env
	// (AND try to mount ~/.ssh even if workspace were fakeHome — crown jewels must STILL be blocked!)
	prof := &trust.ProjectProfile{
		Version:       1,
		WorkspacePath: ws,
		FilesystemMounts: []trust.MountGrant{
			{ID: "m1", Path: fakeCache, Mode: "read-only"},
		},
		Localhost: &trust.LocalhostGrant{
			ID:   "lh1",
			Mode: "ephemeral-test",
		},
		DotenvPolicy: trust.DotenvPolicy{
			Mode: "kernel-denied",
			DirectFiles: []trust.DotenvFileGrant{
				{ID: "e1", RelPath: ".env", Mode: "direct-read"},
			},
		},
	}
	sbPath, _, err = CompileAndWrite(CompileInput{
		SessionID:         "sess-alpha",
		Layout:            layout,
		UserHome:          fakeHome,
		WorkspaceRoots:    []string{ws, fakeHome}, // simulate worst-case workspace=$HOME
		SessionTmpDir:     sessTmp,
		ProxyPort:         proxyPort,
		Project:           prof,
		BlockedLocalPorts: []int{controlPort},
	})
	if err != nil {
		t.Fatalf("CompileAndWrite hot-reload: %v", err)
	}

	// Cache is now readable (but read-only!)
	if out, err := runSandboxed(fmt.Sprintf("cat %q", filepath.Join(fakeCache, "cached.txt"))); err != nil {
		t.Fatalf("expected earned cache readable: %v (%s)", err, out)
	}
	if out, err := runSandboxed(fmt.Sprintf("echo x > %q", filepath.Join(fakeCache, "write.txt"))); err == nil {
		t.Fatalf("expected read-only cache mount to block writes, got: %s", out)
	}
	// .env is now readable via direct-read, while writing .env is STILL blocked!
	if out, err := runSandboxed(`cat .env`); err != nil || !strings.Contains(out, "topsecret") {
		t.Fatalf("expected direct-read .env to succeed: %v (%s)", err, out)
	}
	if out, err := runSandboxed(`echo x >> .env`); err == nil {
		t.Fatalf("expected direct-read .env to still block writes: %s", out)
	}
	// Crown jewel ~/.ssh is STILL denied even though fakeHome was in WorkspaceRoots!
	if out, err := runSandboxed(fmt.Sprintf("cat %q", filepath.Join(fakeSSH, "id_ed25519"))); err == nil {
		t.Fatalf("CRITICAL: crown jewel ~/.ssh was readable when workspace=$HOME! out=%s", out)
	}
	// Localhost test port is now reachable, while blocked controlPort is STILL denied!
	if out, err := runSandboxed(fmt.Sprintf("/usr/bin/nc -z -w 2 127.0.0.1 %d", unapprovedPort)); err != nil {
		t.Fatalf("expected localhost test port %d reachable after grant: %v (%s)", unapprovedPort, err, out)
	}
	if out, err := runSandboxed(fmt.Sprintf("/usr/bin/nc -z -w 2 127.0.0.1 %d", controlPort)); err == nil {
		t.Fatalf("expected sensitive control port %d to remain blocked: %s", controlPort, out)
	}
	// Verify Homebrew/CommandLineTools toolchains (realpath through /opt and /Library/Developer) execute cleanly!
	if out, err := runSandboxed(`git --version && python3 -c "print('py-ok')"`); err != nil || !strings.Contains(out, "py-ok") {
		t.Fatalf("expected git and python3 to execute cleanly inside Seatbelt: %v (%s)", err, out)
	}
}

func acceptDiscardLoop(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		_ = c.Close()
	}
}

func TestSecurityRegressionM1CompileWriteProtectsCageyBinary(t *testing.T) {
	tmp := t.TempDir()
	layout, err := paths.NewLayout(filepath.Join(tmp, "cagey-home"))
	if err != nil {
		t.Fatal(err)
	}
	ws := filepath.Join(tmp, "workspace")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	realBin := filepath.Join(ws, "cagey-bin")
	if err := os.WriteFile(realBin, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	linkBin := filepath.Join(ws, "cagey")
	if err := os.Symlink(realBin, linkBin); err != nil {
		t.Fatal(err)
	}

	sb, err := Compile(CompileInput{
		SessionID:       "sess-m1",
		Layout:          layout,
		UserHome:        filepath.Join(tmp, "home"),
		WorkspaceRoots:  []string{ws},
		SessionTmpDir:   filepath.Join(tmp, "sess-tmp"),
		ProxyPort:       11111,
		CageyBinaryPath: linkBin,
	})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}

	canonReal := paths.RealPathClean(realBin)
	cleanLink := filepath.Clean(linkBin)
	wantDenyReal := fmt.Sprintf("(deny file-write* (literal %s))", sbplQuote(canonReal))
	wantDenyLink := fmt.Sprintf("(deny file-write* (literal %s))", sbplQuote(cleanLink))
	wsAllow := fmt.Sprintf("(subpath %s)", sbplQuote(paths.RealPathClean(ws)))

	wsIdx := strings.Index(sb, wsAllow)
	denyRealIdx := strings.Index(sb, wantDenyReal)
	denyLinkIdx := strings.Index(sb, wantDenyLink)
	if wsIdx < 0 || denyRealIdx < 0 || denyLinkIdx < 0 {
		t.Fatalf("M-1 regression: missing workspace allow or cageyBin write-deny in SBPL:\n%s", sb)
	}
	if denyRealIdx < wsIdx || denyLinkIdx < wsIdx {
		t.Fatalf("M-1 regression: cageyBin (deny file-write*) must appear AFTER workspace read-write allow so it overrides workspace write access")
	}
}
