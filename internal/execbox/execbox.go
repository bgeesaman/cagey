//go:build darwin

package execbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/bgeesaman/cagey/internal/ipc"
	"github.com/bgeesaman/cagey/internal/paths"
)

const ExitFailClosed = 77

type Options struct {
	Layout               *paths.Layout
	AdminSockPath        string // optional override (used in fail-closed unit tests)
	NoAutoStart          bool
	DaemonBinary         string // optional override to `cagey` binary for daemon auto-start
	ExecToken            string // optional per-call correlation token minted during PreToolUse (`-x <token>`)
	ExecTokenProvided    bool   // true when `-x` / `--exec-token` was passed on CLI
	Harness              string
	SessionID            string
	ToolCallID           string
	WorkspacePath        string
	Cwd                  string
	ShellCommand         string   // when set via `-c`, invokes `/bin/zsh -c <ShellCommand>`
	ShellCommandProvided bool     // true when `-c` was passed on CLI (including empty `-c ''`)
	Argv                 []string // when !ShellCommandProvided && ShellCommand == "", executes Argv[0] Argv[1:]...
	Stdin                io.Reader
	Stdout               io.Writer
	Stderr               io.Writer
	BaseEnv              []string
}

// Run executes the requested command inside a fresh `/usr/bin/sandbox-exec -f conv-<id>.sb` process.
// HARD RULE (§4.1.1): If `cagey daemon` cannot be contacted or `sandbox.sb` fails to compile,
// Run NEVER executes the command unsandboxed — it writes a diagnostic to Stderr and returns ExitFailClosed (77).
func Run(ctx context.Context, opts Options) int {
	stderr := opts.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}
	stdout := opts.Stdout
	if stdout == nil {
		stdout = os.Stdout
	}
	stdin := opts.Stdin
	if stdin == nil {
		stdin = os.Stdin
	}

	if (opts.ExecTokenProvided || opts.ExecToken != "") && strings.TrimSpace(opts.ExecToken) == "" {
		fmt.Fprintln(stderr, "cagey exec: fail-closed: empty exec token (-x)")
		return ExitFailClosed
	}

	hasExecToken := opts.ExecTokenProvided || strings.TrimSpace(opts.ExecToken) != ""
	hasShellCmd := opts.ShellCommandProvided || opts.ShellCommand != ""
	if hasShellCmd && len(opts.Argv) > 0 {
		fmt.Fprintln(stderr, "cagey exec: cannot combine -c <cmd> with positional arguments")
		if hasExecToken {
			return ExitFailClosed
		}
		return 2
	}

	var targetArgv []string
	if hasShellCmd {
		shellBin := "/bin/zsh"
		if _, err := os.Stat(shellBin); err != nil {
			shellBin = "/bin/sh"
		}
		targetArgv = []string{shellBin, "-c", "--", opts.ShellCommand}
	} else if len(opts.Argv) > 0 {
		targetArgv = opts.Argv
	} else {
		fmt.Fprintln(stderr, "cagey exec: missing command (specify -c <cmd> or -- <prog> [args...])")
		if hasExecToken {
			return ExitFailClosed
		}
		return 2
	}

	layout := opts.Layout
	if layout == nil {
		var err error
		layout, err = paths.Resolve()
		if err != nil {
			fmt.Fprintf(stderr, "cagey exec: fail-closed: resolve CAGEY_HOME: %v\n", err)
			return ExitFailClosed
		}
	}

	adminSock := opts.AdminSockPath
	if adminSock == "" {
		adminSock = layout.AdminSockPath
	}

	baseEnv := opts.BaseEnv
	if baseEnv == nil {
		baseEnv = os.Environ()
	}
	envMap := parseEnvMap(baseEnv)

	execToken := strings.TrimSpace(opts.ExecToken)
	origCwd, _ := os.Getwd()
	ws := opts.WorkspacePath
	cwd := opts.Cwd
	sessionID := strings.TrimSpace(opts.SessionID)
	harness := strings.TrimSpace(opts.Harness)
	toolCallID := strings.TrimSpace(opts.ToolCallID)

	if execToken == "" {
		if ws == "" {
			ws = envMap["CAGEY_WORKSPACE"]
		}
		if cwd == "" {
			if ws != "" {
				cleanWS := paths.RealPathClean(ws)
				cleanOrig := paths.RealPathClean(origCwd)
				if cleanOrig != "" && (cleanOrig == cleanWS || strings.HasPrefix(cleanOrig, cleanWS+"/")) {
					cwd = cleanOrig
				} else {
					cwd = cleanWS
				}
			} else {
				cwd = origCwd
			}
		}
		if ws == "" {
			ws = cwd
		}
		if sessionID == "" {
			sessionID = firstNonEmpty(
				envMap["CAGEY_SESSION_ID"],
				envMap["ANTIGRAVITY_CONVERSATION_ID"],
				envMap["CLAUDE_SESSION_ID"],
				"default",
			)
		}
		if harness == "" {
			harness = firstNonEmpty(envMap["CAGEY_HARNESS"], "agy")
		}
		if toolCallID == "" {
			toolCallID = envMap["CAGEY_TOOL_CALL_ID"]
		}
	}

	prepReq := ipc.PrepareExecRequest{
		ExecToken:           execToken,
		SessionID:           sessionID,
		Harness:             harness,
		ToolCallID:          toolCallID,
		WorkspacePath:       ws,
		Cwd:                 cwd,
		DetectedControlPort: detectControlPort(envMap),
		LSAddress:           envMap["ANTIGRAVITY_LS_ADDRESS"],
		CSRFToken:           envMap["ANTIGRAVITY_CSRF_TOKEN"],
	}

	prepResp, err := callPrepareWithAutoStart(ctx, layout, adminSock, prepReq, opts)
	if err != nil {
		fmt.Fprintf(stderr, "cagey exec: fail-closed: %v\n", err)
		return ExitFailClosed
	}
	if prepResp.SandboxProfilePath == "" {
		fmt.Fprintln(stderr, "cagey exec: fail-closed: daemon returned empty sandbox.sb path")
		return ExitFailClosed
	}
	if _, err := os.Stat(prepResp.SandboxProfilePath); err != nil {
		fmt.Fprintf(stderr, "cagey exec: fail-closed: sandbox.sb missing at %s: %v\n", prepResp.SandboxProfilePath, err)
		return ExitFailClosed
	}

	if prepResp.SessionID != "" {
		sessionID = prepResp.SessionID
	}
	if prepResp.Harness != "" {
		harness = prepResp.Harness
	}
	if prepResp.ToolCallID != "" {
		toolCallID = prepResp.ToolCallID
	}
	if prepResp.Cwd != "" {
		cwd = prepResp.Cwd
	} else if cwd == "" {
		cwd = prepResp.WorkspacePath
	}
	if opts.Cwd == "" && prepResp.WorkspacePath != "" {
		cleanWS := paths.RealPathClean(prepResp.WorkspacePath)
		cleanPrepCwd := paths.RealPathClean(cwd)
		cleanOrig := paths.RealPathClean(origCwd)
		if cleanPrepCwd == cleanWS && cleanOrig != "" &&
			(cleanOrig == cleanWS || strings.HasPrefix(cleanOrig, cleanWS+string(filepath.Separator))) {
			cwd = cleanOrig
		}
	}

	childEnv := buildSandboxedEnv(envMap, harness, sessionID, toolCallID, prepResp, opts.DaemonBinary)

	sbArgs := make([]string, 0, 4+len(targetArgv))
	sbArgs = append(sbArgs, "-f", prepResp.SandboxProfilePath, "--")
	sbArgs = append(sbArgs, targetArgv...)

	cmd := exec.CommandContext(ctx, "/usr/bin/sandbox-exec", sbArgs...)
	if cwd != "" {
		cmd.Dir = cwd
	}
	cmd.Env = childEnv
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	if err := cmd.Start(); err != nil {
		fmt.Fprintf(stderr, "cagey exec: fail-closed: start sandbox-exec: %v\n", err)
		return ExitFailClosed
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	doneWait := make(chan struct{})
	go func() {
		select {
		case sig := <-sigCh:
			if cmd.Process != nil {
				_ = cmd.Process.Signal(sig)
			}
		case <-doneWait:
		}
	}()

	waitErr := cmd.Wait()
	close(doneWait)
	signal.Stop(sigCh)

	if waitErr != nil {
		if ee, ok := waitErr.(*exec.ExitError); ok {
			if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
				return 128 + int(ws.Signal())
			}
			return ee.ExitCode()
		}
		return 1
	}
	return 0
}

func isOuterSandboxPermErr(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) || os.IsPermission(err)
}

func outerSandboxDiagnostic(adminSock string, cause error) error {
	return fmt.Errorf(
		"outer OS sandbox blocked access to cagey daemon (%s: %v) — macOS cannot nest Seatbelt sandboxes; switch Antigravity out of 'auto' / '--sandbox' mode (press Shift+Tab to switch to accept-edits, or run 'cagey init --harness agy')",
		adminSock, cause,
	)
}

// EnsureDaemonRunning ensures `cagey daemon` is reachable at layout.AdminSockPath,
// auto-starting it detached under daemon.start.lock in normal CLI runs (skipped during `go test` or CAGEY_NO_AUTOSTART=1).
func EnsureDaemonRunning(ctx context.Context, layout *paths.Layout, daemonBin string) error {
	pingCtx, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	_, pingErr := ipc.CallAdmin(pingCtx, layout.AdminSockPath, ipc.AdminRequest{Type: "status"})
	cancel()
	if pingErr == nil {
		return nil
	}
	if isOuterSandboxPermErr(pingErr) {
		return outerSandboxDiagnostic(layout.AdminSockPath, pingErr)
	}
	if os.Getenv("CAGEY_NO_AUTOSTART") == "1" || strings.HasSuffix(os.Args[0], ".test") {
		return fmt.Errorf("cannot reach cagey daemon at %s (%w)", layout.AdminSockPath, pingErr)
	}
	if err := layout.EnsureDirs(); err != nil {
		return fmt.Errorf("ensure CAGEY_HOME dirs: %w", err)
	}
	lockFile, err := os.OpenFile(layout.DaemonLockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open daemon.start.lock: %w", err)
	}
	defer lockFile.Close()

	_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX)
	defer func() { _ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN) }()

	recheckCtx, recheckCancel := context.WithTimeout(ctx, 300*time.Millisecond)
	_, pingErr = ipc.CallAdmin(recheckCtx, layout.AdminSockPath, ipc.AdminRequest{Type: "status"})
	recheckCancel()
	if pingErr == nil {
		return nil
	}

	if daemonBin == "" {
		daemonBin, err = os.Executable()
		if err != nil {
			return fmt.Errorf("locate cagey executable: %w", err)
		}
	}

	dCmd := exec.Command(daemonBin, "daemon")
	dCmd.Env = append(os.Environ(), "CAGEY_HOME="+layout.Root)
	dCmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	devNull, _ := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if devNull != nil {
		dCmd.Stdin = devNull
		dCmd.Stdout = devNull
		dCmd.Stderr = devNull
	}
	if err := dCmd.Start(); err != nil {
		if devNull != nil {
			_ = devNull.Close()
		}
		return fmt.Errorf("spawn cagey daemon: %w", err)
	}
	_ = dCmd.Process.Release()
	if devNull != nil {
		_ = devNull.Close()
	}

	deadline := time.Now().Add(3 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		c, cCancel := context.WithTimeout(ctx, 300*time.Millisecond)
		_, err := ipc.CallAdmin(c, layout.AdminSockPath, ipc.AdminRequest{Type: "status"})
		cCancel()
		if err == nil {
			return nil
		}
		lastErr = err
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("cagey daemon failed to become ready: %w", lastErr)
}

type rpcRejectionError struct {
	msg string
}

func (e *rpcRejectionError) Error() string { return e.msg }

func callPrepareWithAutoStart(
	ctx context.Context,
	layout *paths.Layout,
	adminSock string,
	prepReq ipc.PrepareExecRequest,
	opts Options,
) (ipc.PrepareExecResponse, error) {
	if out, err := sendPrepareRPC(ctx, adminSock, prepReq); err == nil {
		return out, nil
	} else {
		var rej *rpcRejectionError
		if errors.As(err, &rej) {
			return ipc.PrepareExecResponse{}, err
		}
		if isOuterSandboxPermErr(err) {
			return ipc.PrepareExecResponse{}, outerSandboxDiagnostic(adminSock, err)
		}
		if opts.NoAutoStart || os.Getenv("CAGEY_NO_AUTOSTART") == "1" {
			return ipc.PrepareExecResponse{}, fmt.Errorf("cannot reach cagey daemon at %s (%w)", adminSock, err)
		}
	}

	// Auto-start detached `cagey daemon` under `daemon.start.lock`
	if err := layout.EnsureDirs(); err != nil {
		return ipc.PrepareExecResponse{}, fmt.Errorf("ensure CAGEY_HOME dirs: %w", err)
	}
	lockFile, err := os.OpenFile(layout.DaemonLockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return ipc.PrepareExecResponse{}, fmt.Errorf("open daemon.start.lock: %w", err)
	}
	defer lockFile.Close()

	_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX)
	defer func() { _ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN) }()

	// Re-check status in case another concurrent `cagey exec` just started the daemon!
	recheckCtx, recheckCancel := context.WithTimeout(ctx, 300*time.Millisecond)
	_, pingErr := ipc.CallAdmin(recheckCtx, adminSock, ipc.AdminRequest{Type: "status"})
	recheckCancel()
	if pingErr == nil {
		return sendPrepareRPC(ctx, adminSock, prepReq)
	}

	daemonBin := opts.DaemonBinary
	if daemonBin == "" {
		daemonBin, err = os.Executable()
		if err != nil {
			return ipc.PrepareExecResponse{}, fmt.Errorf("locate cagey executable: %w", err)
		}
	}

	dCmd := exec.Command(daemonBin, "daemon")
	dCmd.Env = append(os.Environ(), "CAGEY_HOME="+layout.Root)
	dCmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	devNull, _ := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if devNull != nil {
		dCmd.Stdin = devNull
		dCmd.Stdout = devNull
		dCmd.Stderr = devNull
	}
	if err := dCmd.Start(); err != nil {
		if devNull != nil {
			_ = devNull.Close()
		}
		return ipc.PrepareExecResponse{}, fmt.Errorf("spawn cagey daemon: %w", err)
	}
	_ = dCmd.Process.Release()
	if devNull != nil {
		_ = devNull.Close()
	}

	deadline := time.Now().Add(3 * time.Second)
	var lastErr error
	ready := false
	for time.Now().Before(deadline) {
		c, cCancel := context.WithTimeout(ctx, 300*time.Millisecond)
		_, sErr := ipc.CallAdmin(c, adminSock, ipc.AdminRequest{Type: "status"})
		cCancel()
		if sErr == nil {
			ready = true
			break
		}
		lastErr = sErr
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		return ipc.PrepareExecResponse{}, fmt.Errorf("cagey daemon failed to become ready on %s within 3s: %v", adminSock, lastErr)
	}
	return sendPrepareRPC(ctx, adminSock, prepReq)
}

func sendPrepareRPC(ctx context.Context, adminSock string, prepReq ipc.PrepareExecRequest) (ipc.PrepareExecResponse, error) {
	rpcCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	resp, err := ipc.CallAdmin(rpcCtx, adminSock, ipc.AdminRequest{
		Type:        "prepare_exec",
		PrepareExec: &prepReq,
	})
	if err != nil {
		return ipc.PrepareExecResponse{}, err
	}
	if !resp.OK {
		return ipc.PrepareExecResponse{}, &rpcRejectionError{msg: resp.Err}
	}
	raw, err := json.Marshal(resp.Data)
	if err != nil {
		return ipc.PrepareExecResponse{}, err
	}
	var out ipc.PrepareExecResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return ipc.PrepareExecResponse{}, err
	}
	return out, nil
}

// buildSandboxedEnv strips harness control tokens & raw host credentials and injects
// cagey proxy, CA bundle, filtered ssh-agent, GIT_SSH_COMMAND, and bound synthetic credentials.
func buildSandboxedEnv(
	base map[string]string,
	harness, sessionID, toolCallID string,
	prep ipc.PrepareExecResponse,
	explicitCageyBin string,
) []string {
	clean := make(map[string]string, len(base)+24)
	for k, v := range base {
		if shouldScrubEnvKey(k) {
			continue
		}
		clean[k] = v
	}

	cageyBin := explicitCageyBin
	if cageyBin == "" {
		if selfExe, err := os.Executable(); err == nil {
			cageyBin = paths.RealPathClean(selfExe)
		} else {
			cageyBin = "cagey"
		}
	}

	proxyURL := "http://" + prep.ProxyAddress
	clean["CAGEY_SESSION_ID"] = sessionID
	clean["CAGEY_HARNESS"] = harness
	if toolCallID != "" {
		clean["CAGEY_TOOL_CALL_ID"] = toolCallID
	} else {
		delete(clean, "CAGEY_TOOL_CALL_ID")
	}
	clean["CAGEY_WORKSPACE"] = prep.WorkspacePath
	if prep.ProxyToken != "" {
		clean["CAGEY_PROXY_TOKEN"] = prep.ProxyToken
	} else {
		delete(clean, "CAGEY_PROXY_TOKEN")
	}
	clean["TMPDIR"] = prep.SessionTmpDir
	if prep.SessionTmpDir != "" {
		clean["TMPPREFIX"] = filepath.Join(prep.SessionTmpDir, "zsh")
		clean["XCRUN_CACHE_PATH"] = filepath.Join(prep.SessionTmpDir, "xcrun_db")
	}

	clean["HTTP_PROXY"] = proxyURL
	clean["HTTPS_PROXY"] = proxyURL
	clean["ALL_PROXY"] = proxyURL
	clean["http_proxy"] = proxyURL
	clean["https_proxy"] = proxyURL
	clean["all_proxy"] = proxyURL

	if prep.HasLocalhostGrant {
		clean["NO_PROXY"] = "127.0.0.1,localhost"
		clean["no_proxy"] = "127.0.0.1,localhost"
	} else {
		delete(clean, "NO_PROXY")
		delete(clean, "no_proxy")
	}

	if prep.CABundlePath != "" {
		clean["SSL_CERT_FILE"] = prep.CABundlePath
		clean["CURL_CA_BUNDLE"] = prep.CABundlePath
		clean["REQUESTS_CA_BUNDLE"] = prep.CABundlePath
		clean["NODE_EXTRA_CA_CERTS"] = prep.CABundlePath
		clean["GIT_SSL_CAINFO"] = prep.CABundlePath
		clean["CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE"] = prep.CABundlePath
		clean["AWS_CA_BUNDLE"] = prep.CABundlePath
	}

	if prep.SSHAgentSockPath != "" {
		clean["SSH_AUTH_SOCK"] = prep.SSHAgentSockPath
	}
	knownHostsOpts := ""
	if prep.SessionPublicDir != "" {
		khPath := filepath.Join(prep.SessionPublicDir, "known_hosts")
		knownHostsOpts = fmt.Sprintf(
			" -o UserKnownHostsFile='%s' -o GlobalKnownHostsFile=/dev/null -o StrictHostKeyChecking=accept-new -o UpdateHostKeys=no",
			shellSingleQuoteEscape(khPath),
		)
	}
	clean["GIT_SSH_COMMAND"] = fmt.Sprintf(
		"ssh -o ProxyCommand='%s ssh-proxy --session %s --harness %s %%h %%p' -o IdentitiesOnly=no%s",
		shellSingleQuoteEscape(cageyBin),
		shellSingleQuoteEscape(sessionID),
		shellSingleQuoteEscape(harness),
		knownHostsOpts,
	)

	// Project-bound 1:1 synthetic credentials (empty in zero-trust baseline!)
	for k, v := range prep.SyntheticEnv {
		clean[k] = v
	}

	keys := make([]string, 0, len(clean))
	for k := range clean {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+clean[k])
	}
	return out
}

func shouldScrubEnvKey(key string) bool {
	upper := strings.ToUpper(strings.TrimSpace(key))
	switch upper {
	case "CAGEY_PROXY_TOKEN",
		"ANTIGRAVITY_CSRF_TOKEN",
		"ANTIGRAVITY_LS_ADDRESS",
		"CLAUDE_CODE_SSE_PORT",
		"SSH_AUTH_SOCK",
		"SSH_AGENT_PID",
		"GPG_AGENT_INFO",
		"AWS_ACCESS_KEY_ID",
		"AWS_SECRET_ACCESS_KEY",
		"AWS_SESSION_TOKEN",
		"AWS_PROFILE",
		"AWS_SHARED_CREDENTIALS_FILE",
		"AWS_CONFIG_FILE",
		"GITHUB_TOKEN",
		"GH_TOKEN",
		"GOOGLE_APPLICATION_CREDENTIALS",
		"GOOGLE_OAUTH_ACCESS_TOKEN",
		"GOOGLE_CLOUD_PROJECT",
		"GCLOUD_PROJECT",
		"CLOUDSDK_AUTH_ACCESS_TOKEN",
		"CLOUDSDK_CONFIG",
		"CLOUDSDK_CORE_PROJECT",
		"CLOUDSDK_ACTIVE_CONFIG_NAME",
		"OPENAI_API_KEY",
		"ANTHROPIC_API_KEY",
		"GEMINI_API_KEY":
		return true
	}
	if strings.HasPrefix(upper, "CODEX_INTERNAL_") {
		return true
	}
	return false
}

func detectControlPort(envMap map[string]string) int {
	if raw := strings.TrimSpace(envMap["ANTIGRAVITY_LS_ADDRESS"]); raw != "" {
		if !strings.Contains(raw, "://") {
			raw = "http://" + raw
		}
		if u, err := url.Parse(raw); err == nil {
			if _, pStr, sErr := net.SplitHostPort(u.Host); sErr == nil {
				if p, pErr := strconv.Atoi(pStr); pErr == nil && p > 0 {
					return p
				}
			}
		}
	}
	if pStr := strings.TrimSpace(envMap["CLAUDE_CODE_SSE_PORT"]); pStr != "" {
		if p, err := strconv.Atoi(pStr); err == nil && p > 0 {
			return p
		}
	}
	return 0
}

func parseEnvMap(env []string) map[string]string {
	m := make(map[string]string, len(env))
	for _, entry := range env {
		if k, v, ok := strings.Cut(entry, "="); ok && k != "" {
			m[k] = v
		}
	}
	return m
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func shellSingleQuoteEscape(s string) string {
	return strings.ReplaceAll(s, "'", `'"'"'`)
}
