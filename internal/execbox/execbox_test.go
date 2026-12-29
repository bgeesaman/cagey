//go:build darwin

package execbox

import (
	"bytes"
	"context"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bgeesaman/cagey/internal/daemon"
	"github.com/bgeesaman/cagey/internal/paths"
	"github.com/bgeesaman/cagey/internal/trust"
)

func TestM1ValidationGateEndToEnd(t *testing.T) {
	probe := exec.Command("/usr/bin/sandbox-exec", "-p", "(version 1) (allow default)", "/usr/bin/true")
	if out, err := probe.CombinedOutput(); err != nil {
		t.Fatalf("real /usr/bin/sandbox-exec required for M1 validation gate: %v (%s)", err, strings.TrimSpace(string(out)))
	}

	tmp := t.TempDir()
	cageyRoot := filepath.Join(tmp, "cagey-home")
	fakeHome := filepath.Join(tmp, "fake-home")
	ws := filepath.Join(fakeHome, "code", "app")
	fakeGoCache := filepath.Join(fakeHome, "go")
	fakeSSH := filepath.Join(fakeHome, ".ssh")

	for _, d := range []string{ws, fakeGoCache, fakeSSH} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(ws, ".env"), []byte("API_SECRET=hunter2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, ".env.example"), []byte("API_SECRET=example\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fakeGoCache, "mod.txt"), []byte("cached-mod\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fakeSSH, "id_ed25519"), []byte("PRIVATE_KEY\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Local HTTPS upstream server representing an external API (accessed ONLY through cagey MITM proxy!)
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"service":"mock-upstream","ok":true}`))
	}))
	defer upstream.Close()
	upURL, _ := url.Parse(upstream.URL)
	// Map external hostname `api.mock.local` -> upstream listener via custom dialer or use 127.0.0.1:<port> via proxy!
	// Wait: inside sandbox, direct connect to upstream's 127.0.0.1:<port> is kernel-denied before localhost grant,
	// while cagey daemon runs on the host and CAN connect to upstream!
	upPool := x509.NewCertPool()
	upPool.AddCert(upstream.Certificate())

	// Separate loopback test server to test unapproved vs earned localhost grants
	localTestLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer localTestLn.Close()
	go func() {
		for {
			c, err := localTestLn.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("LOCAL_OK\n"))
			_ = c.Close()
		}
	}()
	localTestPort := localTestLn.Addr().(*net.TCPAddr).Port

	layout, err := paths.NewLayout(cageyRoot)
	if err != nil {
		t.Fatal(err)
	}
	cfg := paths.DefaultConfig()
	cfg.Address = "127.0.0.1:0"

	d, err := daemon.New(daemon.Options{
		Layout:             layout,
		ConfigOverride:     &cfg,
		ExtraUpstreamRoots: upPool,
		UserHomeOverride:   fakeHome,
		SuperviseUI:        false,
	})
	if err != nil {
		t.Fatalf("daemon.New: %v", err)
	}
	if err := d.Start(); err != nil {
		t.Fatalf("daemon.Start: %v", err)
	}
	defer d.Close()

	runExec := func(shellCmd string) (int, string, string) {
		var outBuf, errBuf bytes.Buffer
		code := Run(context.Background(), Options{
			Layout:        layout,
			NoAutoStart:   true,
			Harness:       "agy",
			SessionID:     "conv-m1",
			ToolCallID:    "tc-m1",
			WorkspacePath: ws,
			Cwd:           ws,
			ShellCommand:  shellCmd,
			Stdout:        &outBuf,
			Stderr:        &errBuf,
			BaseEnv: []string{
				"PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
				"HOME=" + fakeHome,
				"ANTIGRAVITY_CSRF_TOKEN=super-secret-csrf",
				"AWS_SECRET_ACCESS_KEY=raw-host-aws-secret",
			},
		})
		return code, outBuf.String(), errBuf.String()
	}

	// Gate Check 1: Execute tools, write inside workspace + $TMPDIR, verify sensitive env vars scrubbed!
	code, stdout, stderr := runExec(`echo hello > ws-out.txt && echo tmp > "$TMPDIR/tmp.txt" && printf "CSRF=%s AWS=%s" "$ANTIGRAVITY_CSRF_TOKEN" "$AWS_SECRET_ACCESS_KEY"`)
	if code != 0 {
		t.Fatalf("Check 1 failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if stdout != "CSRF= AWS=" {
		t.Fatalf("Check 1 env scrubbing failed: got %q", stdout)
	}

	// Gate Check 2: EPERM reading ~/go, ~/.ssh, and workspace .env, while reading .env.example succeeds!
	if code, out, _ := runExec(`cat .env.example`); code != 0 || !strings.Contains(out, "example") {
		t.Fatalf("Check 2 (.env.example) failed: code=%d out=%q", code, out)
	}
	for _, cmdStr := range []string{
		`cat .env`,
		`cat "$HOME/go/mod.txt"`,
		`cat "$HOME/.ssh/id_ed25519"`,
	} {
		if code, out, _ := runExec(cmdStr); code == 0 {
			t.Fatalf("Check 2 expected EPERM for %q, but exited 0 with %q", cmdStr, out)
		}
	}

	// Gate Check 3a: Direct TCP connect to external IP (1.1.1.1:443) and arbitrary 127.0.0.1:<localTestPort> get EPERM
	if code, out, _ := runExec(`/usr/bin/nc -z -G 1 1.1.1.1 443`); code == 0 {
		t.Fatalf("Check 3a expected direct external IP blocked, exited 0: %s", out)
	}
	if code, out, _ := runExec(`/usr/bin/nc -z -w 1 127.0.0.1 ` + itoa(localTestPort)); code == 0 {
		t.Fatalf("Check 3a expected unapproved localhost port blocked, exited 0: %s", out)
	}

	// Gate Check 3b: HTTPS via cagey proxy returns 0ms structured 403 until project network rule is added
	curlCmd := `/usr/bin/curl -sS -w "\nHTTP_CODE=%{http_code}" "` + upstream.URL + `/v1/data"`
	code, stdout, stderr = runExec(curlCmd)
	if code != 0 || !strings.Contains(stdout, "HTTP_CODE=403") || !strings.Contains(stdout, "request_network_access") {
		t.Fatalf("Check 3b expected structured 403 with MCP hint, got code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Hot-grant project network rule + localhost test grant + ~/go cache mount WITHOUT restarting daemon!
	if _, err := d.TrustEngine().AddProjectNetworkRule(ws, trust.Rule{
		Action: trust.ActionAllow,
		Match: trust.RuleMatch{
			Host:    upURL.Hostname(),
			Methods: []string{"GET"},
			Path:    "/v1/**",
		},
	}); err != nil {
		t.Fatalf("AddProjectNetworkRule: %v", err)
	}
	if _, err := d.TrustEngine().SetProjectLocalhost(ws, "ephemeral-test", nil, "unit test server"); err != nil {
		t.Fatalf("SetProjectLocalhost: %v", err)
	}
	if _, err := d.TrustEngine().AddProjectMount(ws, fakeGoCache, "read-only", "go module cache"); err != nil {
		t.Fatalf("AddProjectMount: %v", err)
	}

	// Note: when localhost grant is active, NO_PROXY=127.0.0.1,localhost is set, so pass `--noproxy ""`
	// for our 127.0.0.1-hosted mock external API (real external domains don't match NO_PROXY=127.0.0.1,localhost).
	curlViaProxyCmd := `/usr/bin/curl -sS --noproxy "" -w "\nHTTP_CODE=%{http_code}" "` + upstream.URL + `/v1/data"`
	code, stdout, stderr = runExec(curlViaProxyCmd)
	if code != 0 || !strings.Contains(stdout, "HTTP_CODE=200") || !strings.Contains(stdout, "mock-upstream") {
		t.Fatalf("Check 3c expected 200 OK after project network rule, got code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// And the very next `cagey exec` can read ~/go/mod.txt AND connect directly to 127.0.0.1:<localTestPort>!
	code, stdout, stderr = runExec(`cat "$HOME/go/mod.txt" && /usr/bin/nc -w 1 127.0.0.1 ` + itoa(localTestPort))
	if code != 0 || !strings.Contains(stdout, "cached-mod") || !strings.Contains(stdout, "LOCAL_OK") {
		t.Fatalf("Check 3d hot .sb reload failed: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Gate Check 4: Fail-closed exit 77 when daemon is stopped and unstartable!
	var fcOut, fcErr bytes.Buffer
	markerFile := filepath.Join(ws, "MUST_NOT_EXIST")
	fcCode := Run(context.Background(), Options{
		Layout:        layout,
		AdminSockPath: filepath.Join(tmp, "nonexistent", "admin.sock"),
		NoAutoStart:   true,
		Harness:       "agy",
		SessionID:     "conv-failclosed",
		WorkspacePath: ws,
		Cwd:           ws,
		ShellCommand:  "touch " + markerFile,
		Stdout:        &fcOut,
		Stderr:        &fcErr,
	})
	if fcCode != ExitFailClosed {
		t.Fatalf("Check 4 expected exit %d, got %d (stderr=%s)", ExitFailClosed, fcCode, fcErr.String())
	}
	if _, err := os.Stat(markerFile); !os.IsNotExist(err) {
		t.Fatalf("CRITICAL: command executed unsandboxed when daemon was unreachable!")
	}
}

func itoa(n int) string {
	return url.QueryEscape(strings.TrimSpace(func() string {
		var b [12]byte
		i := len(b)
		if n == 0 {
			return "0"
		}
		for n > 0 {
			i--
			b[i] = byte('0' + n%10)
			n /= 10
		}
		return string(b[i:])
	}()))
}
