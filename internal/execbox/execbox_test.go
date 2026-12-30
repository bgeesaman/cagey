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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bgeesaman/cagey/internal/daemon"
	"github.com/bgeesaman/cagey/internal/ipc"
	"github.com/bgeesaman/cagey/internal/paths"
	"github.com/bgeesaman/cagey/internal/store"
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

	// Gate Check 5: Compact exec token (-x <token>) resolves session/harness/toolCallID/workspace/subdir cwd
	// and fails closed (exit 77) on replay or unknown token!
	subDir := filepath.Join(ws, "nested", "dir")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := d.HandleHookPre(context.Background(), ipc.HookPreEvent{
		ExecToken: "a1b2c3d4",
		Record: store.ToolCallRecord{
			ToolCallID:     "tc-tok-1",
			SessionKey:     "claude:conv:sess-tok-1",
			Harness:        "claude",
			ConversationID: "sess-tok-1",
			WorkspacePath:  ws,
			Cwd:            subDir,
			ToolName:       "Bash",
			HookDecision:   "allow",
			Status:         "running",
		},
	}); err != nil {
		t.Fatalf("HandleHookPre: %v", err)
	}

	var tokOut, tokErr bytes.Buffer
	tokCode := Run(context.Background(), Options{
		Layout:       layout,
		NoAutoStart:  true,
		ExecToken:    "a1b2c3d4",
		ShellCommand: `printf "%s|%s|%s|%s|%s" "$(pwd -P)" "$CAGEY_HARNESS" "$CAGEY_SESSION_ID" "$CAGEY_TOOL_CALL_ID" "$CAGEY_WORKSPACE"`,
		Stdout:       &tokOut,
		Stderr:       &tokErr,
		BaseEnv: []string{
			"PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
			"HOME=" + fakeHome,
		},
	})
	if tokCode != 0 {
		t.Fatalf("Check 5 exec token failed: code=%d stdout=%q stderr=%q", tokCode, tokOut.String(), tokErr.String())
	}
	wantTokOut := paths.RealPathClean(subDir) + "|claude|sess-tok-1|tc-tok-1|" + paths.RealPathClean(ws)
	if tokOut.String() != wantTokOut {
		t.Fatalf("Check 5 exec token attribution mismatch:\n got: %q\nwant: %q", tokOut.String(), wantTokOut)
	}

	// Replaying the same token or passing an unknown token MUST fail closed with exit 77 and zero stdout!
	for _, badTok := range []string{"a1b2c3d4", "invalid0"} {
		var rOut, rErr bytes.Buffer
		rCode := Run(context.Background(), Options{
			Layout:       layout,
			NoAutoStart:  true,
			ExecToken:    badTok,
			ShellCommand: `echo SHOULD_NOT_RUN`,
			Stdout:       &rOut,
			Stderr:       &rErr,
		})
		if rCode != ExitFailClosed || rOut.Len() != 0 {
			t.Fatalf("Check 5 expected fail-closed exit %d with empty stdout for token %q, got code=%d stdout=%q stderr=%q",
				ExitFailClosed, badTok, rCode, rOut.String(), rErr.String())
		}
	}
}

func TestSecurityRegressionH1ConcurrentPrepareExecAndH2AttributionMismatch(t *testing.T) {
	tmp, err := os.MkdirTemp("", "cgex-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmp)

	layout, err := paths.NewLayout(filepath.Join(tmp, "c"))
	if err != nil {
		t.Fatal(err)
	}
	fakeHome := filepath.Join(tmp, "home")
	ws := filepath.Join(fakeHome, "ws-a")
	otherWS := filepath.Join(fakeHome, "ws-b")
	subDir := filepath.Join(ws, "sub")
	for _, dir := range []string{ws, otherWS, subDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	cfg := paths.DefaultConfig()
	cfg.Address = "127.0.0.1:0"
	d, err := daemon.New(daemon.Options{
		Layout:           layout,
		ConfigOverride:   &cfg,
		UserHomeOverride: fakeHome,
		SuperviseUI:      false,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.IPCServer().Start(); err != nil {
		_ = d.Close()
		t.Fatal(err)
	}
	defer d.Close()

	// Check whether /private/tmp root is writable (true on host, false when running inside an outer Seatbelt sandbox).
	hostTmpWritable := false
	if probeDir, pErr := os.MkdirTemp("/private/tmp", "cg-probe-"); pErr == nil {
		_ = os.RemoveAll(probeDir)
		hostTmpWritable = true
	}

	ctx := context.Background()

	// H-1a: 32 concurrent PrepareExec goroutines racing when token is in RAM + SQLite (warm ticket race).
	const raceTokWarm = "111111112222222233333333"
	if err := d.HandleHookPre(ctx, ipc.HookPreEvent{
		ExecToken: raceTokWarm,
		Record: store.ToolCallRecord{
			ToolCallID:     "tc-race-warm",
			SessionKey:     "claude:ws:" + paths.RealPathClean(ws) + ":ppid:4242",
			Harness:        "claude",
			ConversationID: "",
			WorkspacePath:  ws,
			Cwd:            ws,
			ToolName:       "Bash",
			HookDecision:   "allow",
			Status:         "running",
		},
	}); err != nil {
		t.Fatal(err)
	}

	runRace := func(targetDaemon *daemon.Daemon, tok string) (passedGate int32, rejectedToken int32) {
		const workers = 32
		startBarrier := make(chan struct{})
		var wg sync.WaitGroup
		var wins, rejects atomic.Int32
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-startBarrier
				_, pErr := targetDaemon.PrepareExec(ctx, ipc.PrepareExecRequest{ExecToken: tok})
				if pErr == nil {
					wins.Add(1)
					return
				}
				if !hostTmpWritable && strings.Contains(pErr.Error(), "compile sandbox.sb:") {
					// Inside an outer Seatbelt sandbox, reaching CompileAndWrite proves this single goroutine won token consumption!
					wins.Add(1)
					return
				}
				if strings.Contains(pErr.Error(), "already-consumed") || strings.Contains(pErr.Error(), "unknown") {
					rejects.Add(1)
				}
			}()
		}
		close(startBarrier)
		wg.Wait()
		return wins.Load(), rejects.Load()
	}

	if gotWins, gotRejects := runRace(d, raceTokWarm); gotWins != 1 || gotRejects != 31 {
		t.Fatalf("H-1 regression (warm RAM+DB race): expected 1 winner & 31 fail-closed rejects, got wins=%d rejects=%d", gotWins, gotRejects)
	}

	// Verify L-2: SessionKey stored on execTicket ("claude:ws:...:ppid:4242") was upserted into sessions!
	sessions, err := d.Store().ListSessions(ctx, store.ListSessionsFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	foundCustomKey := false
	for _, sm := range sessions {
		if strings.Contains(sm.SessionKey, ":ppid:4242") {
			foundCustomKey = true
			break
		}
	}
	if !foundCustomKey {
		t.Fatalf("L-2 regression: expected execTicket SessionKey preserved in sessions, got %+v", sessions)
	}

	// H-2: Valid ExecToken + conflicting WorkspacePath / SessionID / Harness / ToolCallID / Cwd MUST fail closed!
	mismatchCases := []struct {
		name   string
		mutate func(*ipc.PrepareExecRequest)
	}{
		{"WorkspacePath", func(r *ipc.PrepareExecRequest) { r.WorkspacePath = otherWS }},
		{"SessionID", func(r *ipc.PrepareExecRequest) { r.SessionID = "spoofed-session" }},
		{"Harness", func(r *ipc.PrepareExecRequest) { r.Harness = "codex" }},
		{"ToolCallID", func(r *ipc.PrepareExecRequest) { r.ToolCallID = "spoofed-tc" }},
		{"Cwd", func(r *ipc.PrepareExecRequest) { r.Cwd = ws }}, // ticket has subDir!
	}
	for i, mc := range mismatchCases {
		tok := "aaaa0000bbbb1111cccc222" + string(rune('0'+i))
		tcID := "tc-h2-" + mc.name
		if err := d.HandleHookPre(ctx, ipc.HookPreEvent{
			ExecToken: tok,
			Record: store.ToolCallRecord{
				ToolCallID:     tcID,
				SessionKey:     "agy:conv:sess-real",
				Harness:        "agy",
				ConversationID: "sess-real",
				WorkspacePath:  ws,
				Cwd:            subDir,
				ToolName:       "run_command",
				HookDecision:   "allow",
				Status:         "running",
			},
		}); err != nil {
			t.Fatal(err)
		}
		req := ipc.PrepareExecRequest{ExecToken: tok}
		mc.mutate(&req)
		if resp, err := d.PrepareExec(ctx, req); err == nil {
			t.Fatalf("H-2 regression (%s): expected fail-closed error on conflicting request, got %+v", mc.name, resp)
		}
	}

	// L-1: buildSandboxedEnv must delete inherited CAGEY_TOOL_CALL_ID when toolCallID == ""
	envList := buildSandboxedEnv(
		map[string]string{"CAGEY_TOOL_CALL_ID": "stale-tc-id", "PATH": "/usr/bin:/bin"},
		"agy", "sess-1", "",
		ipc.PrepareExecResponse{ProxyAddress: "127.0.0.1:9999", WorkspacePath: ws},
		"/opt/homebrew/bin/cagey",
	)
	for _, kv := range envList {
		if strings.HasPrefix(kv, "CAGEY_TOOL_CALL_ID=") {
			t.Fatalf("L-1 regression: stale CAGEY_TOOL_CALL_ID leaked into child env when toolCallID is empty: %q", kv)
		}
		if strings.HasPrefix(kv, "CAGEY_PROXY_TOKEN=") {
			t.Fatalf("H-4 regression: CAGEY_PROXY_TOKEN leaked when PrepareExecResponse.ProxyToken is empty: %q", kv)
		}
	}
	envWithProxyTok := buildSandboxedEnv(
		map[string]string{"CAGEY_PROXY_TOKEN": "stale-forged-token", "PATH": "/usr/bin:/bin"},
		"agy", "sess-1", "tc-1",
		ipc.PrepareExecResponse{ProxyAddress: "127.0.0.1:9999", WorkspacePath: ws, ProxyToken: "00112233445566778899aabbccddeeff"},
		"/opt/homebrew/bin/cagey",
	)
	foundProxyTok := false
	for _, kv := range envWithProxyTok {
		if kv == "CAGEY_PROXY_TOKEN=00112233445566778899aabbccddeeff" {
			foundProxyTok = true
		} else if strings.HasPrefix(kv, "CAGEY_PROXY_TOKEN=") {
			t.Fatalf("H-4 regression: unexpected CAGEY_PROXY_TOKEN entry %q", kv)
		}
	}
	if !foundProxyTok {
		t.Fatalf("H-4 regression: expected CAGEY_PROXY_TOKEN injected by buildSandboxedEnv")
	}

	// L-3: With running daemon and NoAutoStart: false, invalid -x token fails closed immediately (no 3s retry loop!)
	start := time.Now()
	var l3Out, l3Err bytes.Buffer
	l3Code := Run(ctx, Options{
		Layout:            layout,
		NoAutoStart:       false,
		ExecToken:         "deadbeefdeadbeefdeadbeef",
		ExecTokenProvided: true,
		ShellCommand:      "echo MUST_NOT_RUN",
		Stdout:            &l3Out,
		Stderr:            &l3Err,
	})
	elapsed := time.Since(start)
	if l3Code != ExitFailClosed || l3Out.Len() != 0 {
		t.Fatalf("L-3 expected ExitFailClosed (%d), got %d (out=%q err=%q)", ExitFailClosed, l3Code, l3Out.String(), l3Err.String())
	}
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("L-3 regression: permanent token rejection took %v (expected immediate fail-closed without 3s retry loop)", elapsed)
	}

	// H-3 in execbox.Run: Empty `-x ""` fails closed (77) immediately
	var emptyTokOut, emptyTokErr bytes.Buffer
	if code := Run(ctx, Options{
		Layout:            layout,
		NoAutoStart:       true,
		ExecToken:         "   ",
		ExecTokenProvided: true,
		ShellCommand:      "echo NEVER",
		Stdout:            &emptyTokOut,
		Stderr:            &emptyTokErr,
	}); code != ExitFailClosed || emptyTokOut.Len() != 0 {
		t.Fatalf("H-3 regression: empty ExecToken exited %d (out=%q)", code, emptyTokOut.String())
	}

	probe := exec.Command("/usr/bin/sandbox-exec", "-p", "(version 1) (allow default)", "/usr/bin/true")
	if hostTmpWritable && probe.Run() == nil {
		// Empty `-c ''`
		var emptyCmdOut, emptyCmdErr bytes.Buffer
		if code := Run(ctx, Options{
			Layout:               layout,
			NoAutoStart:          true,
			Harness:              "agy",
			SessionID:            "sess-l4",
			WorkspacePath:        ws,
			Cwd:                  ws,
			ShellCommand:         "",
			ShellCommandProvided: true,
			Stdout:               &emptyCmdOut,
			Stderr:               &emptyCmdErr,
		}); code != 0 {
			t.Fatalf("L-4 regression: empty -c '' failed with code=%d stderr=%q", code, emptyCmdErr.String())
		}

		// M-3: Host process chdir into `subDir` while ticket has `Cwd: ws` (`prepResp.Cwd == prepResp.WorkspacePath`)
		const subdirTok = "dddd4444eeee5555ffff6666"
		if err := d.HandleHookPre(ctx, ipc.HookPreEvent{
			ExecToken: subdirTok,
			Record: store.ToolCallRecord{
				ToolCallID:     "tc-m3-getcwd",
				SessionKey:     "claude:conv:sess-m3",
				Harness:        "claude",
				ConversationID: "sess-m3",
				WorkspacePath:  ws,
				Cwd:            ws, // hook envelope only reported workspace root
				ToolName:       "Bash",
				HookDecision:   "allow",
				Status:         "running",
			},
		}); err != nil {
			t.Fatal(err)
		}
		prevWd, _ := os.Getwd()
		if err := os.Chdir(subDir); err == nil {
			var subOut, subErr bytes.Buffer
			subCode := Run(ctx, Options{
				Layout:            layout,
				NoAutoStart:       true,
				ExecToken:         subdirTok,
				ExecTokenProvided: true,
				ShellCommand:      "pwd -P",
				Stdout:            &subOut,
				Stderr:            &subErr,
			})
			_ = os.Chdir(prevWd)
			if subCode != 0 || strings.TrimSpace(subOut.String()) != paths.RealPathClean(subDir) {
				t.Fatalf("M-3 regression: expected host subdir %q preserved, got code=%d out=%q err=%q",
					paths.RealPathClean(subDir), subCode, subOut.String(), subErr.String())
			}
		}
	}

	// H-1b: Restart daemon (cold SQLite ConsumeExecToken path) and race 32 goroutines on the same token!
	const raceTokCold = "777777778888888899999999"
	if err := d.HandleHookPre(ctx, ipc.HookPreEvent{
		ExecToken: raceTokCold,
		Record: store.ToolCallRecord{
			ToolCallID:     "tc-race-cold",
			SessionKey:     "agy:conv:sess-cold",
			Harness:        "agy",
			ConversationID: "sess-cold",
			WorkspacePath:  ws,
			Cwd:            ws,
			ToolName:       "run_command",
			HookDecision:   "allow",
			Status:         "running",
		},
	}); err != nil {
		t.Fatal(err)
	}
	_ = d.Close()

	dCold, err := daemon.New(daemon.Options{
		Layout:           layout,
		ConfigOverride:   &cfg,
		UserHomeOverride: fakeHome,
		SuperviseUI:      false,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer dCold.Close()

	if gotColdWins, gotColdRejects := runRace(dCold, raceTokCold); gotColdWins != 1 || gotColdRejects != 31 {
		t.Fatalf("H-1 regression (cold SQLite race): expected 1 winner & 31 fail-closed rejects, got wins=%d rejects=%d",
			gotColdWins, gotColdRejects)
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
