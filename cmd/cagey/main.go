package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/bgeesaman/cagey/internal/approval"
	"github.com/bgeesaman/cagey/internal/daemon"
	"github.com/bgeesaman/cagey/internal/execbox"
	"github.com/bgeesaman/cagey/internal/ipc"
	"github.com/bgeesaman/cagey/internal/paths"
	"github.com/bgeesaman/cagey/internal/store"
	"github.com/bgeesaman/cagey/internal/trust"
)

// Optional subcommand hooks wired as M2 and M3 packages are added.
var (
	version         = "0.3.1"
	subcommandHooks = map[string]func([]string) error{}
	daemonAttachFns []func(*daemon.Daemon) error
)

func main() {
	if len(os.Args) > 1 {
		switch {
		case os.Args[1] == "exec":
			os.Exit(cmdExec(os.Args[2:]))
		case os.Args[1] == "-c", os.Args[1] == "-x", strings.HasPrefix(os.Args[1], "-x="),
			os.Args[1] == "--exec-token", strings.HasPrefix(os.Args[1], "--exec-token="),
			os.Args[1] == "-exec-token", strings.HasPrefix(os.Args[1], "-exec-token="):
			os.Exit(cmdExec(os.Args[1:]))
		}
	}
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "cagey: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		printUsage()
		return nil
	}
	if fn, ok := subcommandHooks[args[0]]; ok {
		return fn(args[1:])
	}
	switch args[0] {
	case "help", "-h", "--help":
		printUsage()
		return nil
	case "version", "-v", "--version":
		for _, a := range args[1:] {
			if a == "--json" {
				return writeJSON(map[string]string{"version": version})
			}
		}
		fmt.Printf("cagey %s\n", version)
		return nil
	case "daemon":
		return cmdDaemon(args[1:])
	case "status":
		return cmdStatus(args[1:])
	case "mode":
		return cmdMode(args[1:])
	case "trust":
		return cmdTrust(args[1:])
	case "rules":
		return cmdRules(args[1:])
	case "logs":
		return cmdLogs(args[1:])
	case "sessions":
		return cmdSessions(args[1:])
	case "proposals":
		return cmdProposals(args[1:])
	case "pending":
		return cmdPending(args[1:])
	case "approve":
		return cmdApprove(args[1:])
	case "deny":
		return cmdDeny(args[1:])
	default:
		return fmt.Errorf("unknown subcommand %q (run 'cagey help' for usage)", args[0])
	}
}

func printUsage() {
	fmt.Println(`cagey — Per-command macOS Seatbelt sandbox, L7 TLS credential proxy & compounding project trust

Usage:
  cagey init [--harness agy,claude,codex,omp,pi] [--skip-keychain] [--binary <path>]
  cagey uninstall [--harness agy,claude,codex,omp,pi] [--skip-keychain]
  cagey daemon [start|stop|restart|status] [--no-ui] [--config <path>]
  cagey exec [--harness <h>] [--session <id>] [--tool-call-id <tid>] [--workspace <dir>] [--cwd <dir>] [-c <cmd> | -- <prog> [args...]]
  cagey -c <cmd> [-x <token>]
  cagey ssh-proxy [--session <id>] [--harness <h>] <host> <port>
  cagey status [--json]
  cagey mode [active|lockdown] [--json]
  cagey mode --project [dir] [steady|learning|lockdown] [--json]
  cagey trust [list|revoke|reset] [--workspace <dir>] [--json]
  cagey rules [list|add|remove] [flags]
  cagey sessions [list|label] [flags]
  cagey proposals [list|approve|dismiss] [flags]
  cagey logs [--timeline] [--session <key|conv>] [--host <host>] [--blocked] [--limit <n>] [--json]
  cagey pending [--json]
  cagey approve <request-id> [--scope project|session|get-session|once]
  cagey deny <request-id>
  cagey hook [--harness agy|claude|codex|omp|pi]
  cagey mcp [--harness <h>] [--forensics]
  cagey version [--json]`)
}

func cmdExec(args []string) int {
	return runCmdExec(context.Background(), args, execbox.Options{})
}

func isExecTokenFlag(s string) bool {
	return s == "-x" || s == "--exec-token" || s == "-exec-token" ||
		strings.HasPrefix(s, "-x=") || strings.HasPrefix(s, "--exec-token=") || strings.HasPrefix(s, "-exec-token=")
}

func runCmdExec(ctx context.Context, args []string, baseOpts execbox.Options) int {
	stderr := baseOpts.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}

	// Pre-scan flags before `--` so any parse error when `-x` / `--exec-token` is present
	// anywhere on the command line strictly fails closed (ExitFailClosed = 77).
	sawExecToken := baseOpts.ExecTokenProvided || strings.TrimSpace(baseOpts.ExecToken) != ""
	for j := 0; j < len(args); j++ {
		aj := args[j]
		if aj == "--" {
			break
		}
		if isExecTokenFlag(aj) {
			sawExecToken = true
			if (aj == "-x" || aj == "--exec-token" || aj == "-exec-token") && j+1 < len(args) && !isExecTokenFlag(args[j+1]) {
				j++
			}
			continue
		}
		switch aj {
		case "-c", "--harness", "-harness",
			"--session", "-session",
			"--tool-call-id", "-tool-call-id",
			"--workspace", "-workspace",
			"--cwd", "-cwd":
			if j+1 < len(args) && !isExecTokenFlag(args[j+1]) {
				j++
			}
		}
	}

	failCode := func() int {
		if sawExecToken {
			return execbox.ExitFailClosed
		}
		return 2
	}

	var harnessName, sessionID, toolCallID, workspacePath, cwd, shellCmd, execToken string
	var shellCmdProvided, execTokenProvided bool
	noAutoStart := baseOpts.NoAutoStart
	var argv []string

	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			argv = append(argv, args[i+1:]...)
			break
		}
		switch {
		case a == "--no-autostart" || a == "-no-autostart":
			noAutoStart = true
		case a == "-c":
			if shellCmdProvided || baseOpts.ShellCommandProvided {
				fmt.Fprintln(stderr, "cagey exec: duplicate -c flag is not allowed")
				return failCode()
			}
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "cagey exec: flag -c requires a command argument")
				return failCode()
			}
			i++
			shellCmd = args[i]
			shellCmdProvided = true
		case strings.HasPrefix(a, "-c="):
			if shellCmdProvided || baseOpts.ShellCommandProvided {
				fmt.Fprintln(stderr, "cagey exec: duplicate -c flag is not allowed")
				return failCode()
			}
			shellCmd = strings.TrimPrefix(a, "-c=")
			shellCmdProvided = true
		case a == "-x" || a == "--exec-token" || a == "-exec-token":
			sawExecToken = true
			if execTokenProvided || baseOpts.ExecTokenProvided {
				fmt.Fprintln(stderr, "cagey exec: fail-closed: duplicate exec token (-x) flag is not allowed")
				return execbox.ExitFailClosed
			}
			execTokenProvided = true
			if i+1 >= len(args) {
				fmt.Fprintf(stderr, "cagey exec: fail-closed: flag %s requires a token argument\n", a)
				return execbox.ExitFailClosed
			}
			i++
			execToken = args[i]
		case strings.HasPrefix(a, "-x="):
			sawExecToken = true
			if execTokenProvided || baseOpts.ExecTokenProvided {
				fmt.Fprintln(stderr, "cagey exec: fail-closed: duplicate exec token (-x) flag is not allowed")
				return execbox.ExitFailClosed
			}
			execTokenProvided = true
			execToken = strings.TrimPrefix(a, "-x=")
		case strings.HasPrefix(a, "--exec-token="):
			sawExecToken = true
			if execTokenProvided || baseOpts.ExecTokenProvided {
				fmt.Fprintln(stderr, "cagey exec: fail-closed: duplicate exec token (-x) flag is not allowed")
				return execbox.ExitFailClosed
			}
			execTokenProvided = true
			execToken = strings.TrimPrefix(a, "--exec-token=")
		case strings.HasPrefix(a, "-exec-token="):
			sawExecToken = true
			if execTokenProvided || baseOpts.ExecTokenProvided {
				fmt.Fprintln(stderr, "cagey exec: fail-closed: duplicate exec token (-x) flag is not allowed")
				return execbox.ExitFailClosed
			}
			execTokenProvided = true
			execToken = strings.TrimPrefix(a, "-exec-token=")
		case a == "--harness" || a == "-harness":
			if i+1 >= len(args) || isExecTokenFlag(args[i+1]) {
				fmt.Fprintf(stderr, "cagey exec: flag %s requires an argument\n", a)
				return failCode()
			}
			i++
			harnessName = args[i]
		case strings.HasPrefix(a, "--harness="):
			harnessName = strings.TrimPrefix(a, "--harness=")
		case strings.HasPrefix(a, "-harness="):
			harnessName = strings.TrimPrefix(a, "-harness=")
		case a == "--session" || a == "-session":
			if i+1 >= len(args) || isExecTokenFlag(args[i+1]) {
				fmt.Fprintf(stderr, "cagey exec: flag %s requires an argument\n", a)
				return failCode()
			}
			i++
			sessionID = args[i]
		case strings.HasPrefix(a, "--session="):
			sessionID = strings.TrimPrefix(a, "--session=")
		case strings.HasPrefix(a, "-session="):
			sessionID = strings.TrimPrefix(a, "-session=")
		case a == "--tool-call-id" || a == "-tool-call-id":
			if i+1 >= len(args) || isExecTokenFlag(args[i+1]) {
				fmt.Fprintf(stderr, "cagey exec: flag %s requires an argument\n", a)
				return failCode()
			}
			i++
			toolCallID = args[i]
		case strings.HasPrefix(a, "--tool-call-id="):
			toolCallID = strings.TrimPrefix(a, "--tool-call-id=")
		case strings.HasPrefix(a, "-tool-call-id="):
			toolCallID = strings.TrimPrefix(a, "-tool-call-id=")
		case a == "--workspace" || a == "-workspace":
			if i+1 >= len(args) || isExecTokenFlag(args[i+1]) {
				fmt.Fprintf(stderr, "cagey exec: flag %s requires an argument\n", a)
				return failCode()
			}
			i++
			workspacePath = args[i]
		case strings.HasPrefix(a, "--workspace="):
			workspacePath = strings.TrimPrefix(a, "--workspace=")
		case strings.HasPrefix(a, "-workspace="):
			workspacePath = strings.TrimPrefix(a, "-workspace=")
		case a == "--cwd" || a == "-cwd":
			if i+1 >= len(args) || isExecTokenFlag(args[i+1]) {
				fmt.Fprintf(stderr, "cagey exec: flag %s requires an argument\n", a)
				return failCode()
			}
			i++
			cwd = args[i]
		case strings.HasPrefix(a, "--cwd="):
			cwd = strings.TrimPrefix(a, "--cwd=")
		case strings.HasPrefix(a, "-cwd="):
			cwd = strings.TrimPrefix(a, "-cwd=")
		case strings.HasPrefix(a, "-"):
			fmt.Fprintf(stderr, "cagey exec: unknown flag %q\n", a)
			return failCode()
		default:
			if shellCmdProvided {
				fmt.Fprintf(stderr, "cagey exec: unexpected positional argument %q with -c\n", a)
				return failCode()
			}
			argv = args[i:]
			i = len(args)
		}
	}

	if shellCmdProvided && len(argv) > 0 {
		fmt.Fprintln(stderr, "cagey exec: cannot combine -c <cmd> with positional arguments")
		return failCode()
	}

	opts := baseOpts
	opts.NoAutoStart = noAutoStart
	if execTokenProvided {
		opts.ExecToken = execToken
		opts.ExecTokenProvided = true
	}
	if harnessName != "" {
		opts.Harness = harnessName
	}
	if sessionID != "" {
		opts.SessionID = sessionID
	}
	if toolCallID != "" {
		opts.ToolCallID = toolCallID
	}
	if workspacePath != "" {
		opts.WorkspacePath = workspacePath
	}
	if cwd != "" {
		opts.Cwd = cwd
	}
	if shellCmdProvided {
		opts.ShellCommand = shellCmd
		opts.ShellCommandProvided = true
	}
	if len(argv) > 0 {
		opts.Argv = argv
	}
	return execbox.Run(ctx, opts)
}

func cmdDaemon(args []string) error {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub := strings.ToLower(strings.TrimSpace(args[0]))
		rest := args[1:]
		switch sub {
		case "status":
			return cmdStatus(rest)
		case "stop":
			layout, err := paths.Resolve()
			if err != nil {
				return err
			}
			stoppedPID, err := stopBackgroundDaemon(layout)
			if err != nil {
				return err
			}
			if stoppedPID == 0 {
				fmt.Println("cagey daemon is not running")
			} else {
				fmt.Printf("Stopped cagey daemon (pid %d)\n", stoppedPID)
			}
			return nil
		case "start":
			layout, err := paths.Resolve()
			if err != nil {
				return err
			}
			if err := ensureBackgroundDaemon(layout, ""); err != nil {
				return err
			}
			pid := queryRunningDaemonPID(layout)
			if pid > 0 {
				fmt.Printf("cagey daemon running (pid %d)\n", pid)
			} else {
				fmt.Println("cagey daemon started")
			}
			return nil
		case "restart":
			layout, err := paths.Resolve()
			if err != nil {
				return err
			}
			oldPID, err := stopBackgroundDaemon(layout)
			if err != nil {
				return err
			}
			if err := ensureBackgroundDaemon(layout, ""); err != nil {
				return err
			}
			newPID := queryRunningDaemonPID(layout)
			if oldPID > 0 && newPID > 0 {
				fmt.Printf("Restarted cagey daemon (pid %d -> %d)\n", oldPID, newPID)
			} else if newPID > 0 {
				fmt.Printf("Started cagey daemon (pid %d)\n", newPID)
			} else {
				fmt.Println("Restarted cagey daemon")
			}
			return nil
		case "run":
			args = rest
		default:
			return fmt.Errorf("unknown 'cagey daemon' subcommand %q (valid: start, stop, restart, status, run)", args[0])
		}
	}

	fs := flag.NewFlagSet("daemon", flag.ContinueOnError)
	configPath := fs.String("config", "", "optional override path to config.yaml")
	noUI := fs.Bool("no-ui", false, "do not supervise cagey-ui companion process")
	uiBin := fs.String("ui-bin", "", "optional override path to cagey-ui binary")
	if err := fs.Parse(args); err != nil {
		return err
	}

	layout, err := paths.Resolve()
	if err != nil {
		return err
	}
	var cfgOverride *paths.Config
	if *configPath != "" {
		c, err := paths.LoadConfig(*configPath)
		if err != nil {
			return err
		}
		cfgOverride = &c
	}

	d, err := daemon.New(daemon.Options{
		Layout:         layout,
		ConfigOverride: cfgOverride,
		SuperviseUI:    !*noUI,
		UIBinaryPath:   *uiBin,
	})
	if err != nil {
		return err
	}
	for _, fn := range daemonAttachFns {
		if err := fn(d); err != nil {
			_ = d.Close()
			return err
		}
	}
	if err := d.Start(); err != nil {
		_ = d.Close()
		return err
	}
	fmt.Fprintf(os.Stderr, "cagey daemon started (home=%s, listeners=%s)\n", layout.Root, strings.Join(d.ActiveListeners(), ", "))

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	fmt.Fprintln(os.Stderr, "cagey daemon shutting down...")
	return d.Close()
}

func queryRunningDaemonPID(layout *paths.Layout) int {
	ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
	defer cancel()
	resp, err := ipc.CallAdmin(ctx, layout.AdminSockPath, ipc.AdminRequest{Type: "status"})
	if err == nil && resp.OK {
		raw, _ := json.Marshal(resp.Data)
		var st ipc.StatusSnapshot
		if json.Unmarshal(raw, &st) == nil && st.PID > 0 {
			return st.PID
		}
	}
	if data, err := os.ReadFile(layout.DaemonPIDPath); err == nil {
		if pid, pErr := strconv.Atoi(strings.TrimSpace(string(data))); pErr == nil && pid > 0 {
			if syscall.Kill(pid, 0) == nil {
				return pid
			}
		}
	}
	return 0
}

func stopBackgroundDaemon(layout *paths.Layout) (int, error) {
	pid := queryRunningDaemonPID(layout)
	if pid <= 0 {
		return 0, nil
	}
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil && !errors.Is(err, syscall.ESRCH) {
		return pid, fmt.Errorf("stop cagey daemon (pid %d): %w", pid, err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if syscall.Kill(pid, 0) != nil {
			return pid, nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return pid, fmt.Errorf("timed out waiting for cagey daemon (pid %d) to exit", pid)
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	layout, err := paths.Resolve()
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	resp, err := ipc.CallAdmin(ctx, layout.AdminSockPath, ipc.AdminRequest{Type: "status"})
	if err != nil {
		if *asJSON {
			return writeJSON(map[string]any{
				"running": false,
				"home":    layout.Root,
				"error":   err.Error(),
			})
		}
		fmt.Printf("Status:  stopped (%v)\nHome:    %s\n", err, layout.Root)
		return nil
	}
	if !resp.OK {
		return errors.New(resp.Err)
	}
	if *asJSON {
		return writeJSON(resp.Data)
	}
	raw, _ := json.Marshal(resp.Data)
	var st ipc.StatusSnapshot
	_ = json.Unmarshal(raw, &st)
	fmt.Printf("Status:            running (pid %d)\n", st.PID)
	fmt.Printf("Home:              %s\n", layout.Root)
	if st.GlobalBypassExpiresAt != "" {
		fmt.Printf("Global mode:       %s (expires %s)\n", st.GlobalMode, st.GlobalBypassExpiresAt)
	} else {
		fmt.Printf("Global mode:       %s (default project mode: %s)\n", st.GlobalMode, st.DefaultProjectMode)
	}
	fmt.Printf("Listeners:         %s\n", strings.Join(st.ActiveListeners, ", "))
	if len(st.Harnesses) > 0 {
		var parts []string
		var unprot []string
		for _, h := range st.Harnesses {
			if !h.Installed {
				continue
			}
			switch {
			case h.Protected:
				parts = append(parts, h.Harness+" ✓")
			case h.Ignored:
				parts = append(parts, h.Harness+" (ignored)")
			default:
				parts = append(parts, h.Harness+" ⚠️ unprotected")
				unprot = append(unprot, h.Harness)
			}
		}
		if len(parts) > 0 {
			fmt.Printf("Agents:            %s\n", strings.Join(parts, ", "))
		}
		if len(unprot) > 0 {
			fmt.Printf("                   -> Run 'cagey init --harness %s' to protect\n", strings.Join(unprot, ","))
		}
	}
	fmt.Printf("Trusted projects:  %d\n", st.ProjectCount)
	fmt.Printf("L7 rules:          %d persistent, %d ephemeral\n", st.PersistentRuleCount, st.EphemeralRuleCount)
	fmt.Printf("Pending approvals: %d\n", len(st.PendingApprovals))
	fmt.Printf("Pending proposals: %d\n", st.PendingProposalCount)
	fmt.Printf("Blocked (last 1h): %d\n", st.RecentBlockedCount)
	return nil
}

func isProjectModeKeyword(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "steady", "learning", "lockdown", "bypass":
		return true
	default:
		return false
	}
}

func cmdMode(args []string) error {
	asJSON := false
	projectScope := false
	projectDir := ""
	var positional []string

	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--json" || a == "-json":
			asJSON = true
		case a == "--project" || a == "-project" || a == "-p":
			projectScope = true
			if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") && !isProjectModeKeyword(args[i+1]) {
				i++
				projectDir = args[i]
			}
		case strings.HasPrefix(a, "--project="):
			projectScope = true
			projectDir = strings.TrimPrefix(a, "--project=")
		case strings.HasPrefix(a, "-project="):
			projectScope = true
			projectDir = strings.TrimPrefix(a, "-project=")
		case strings.HasPrefix(a, "-"):
			return fmt.Errorf("unknown flag %q", a)
		default:
			positional = append(positional, a)
		}
	}

	if projectScope && strings.TrimSpace(projectDir) == "" {
		wd, err := os.Getwd()
		if err != nil {
			return fmt.Errorf("resolve working directory: %w", err)
		}
		projectDir = wd
	}
	if projectDir != "" {
		projectDir = paths.RealPathClean(projectDir)
	}

	if len(positional) > 1 {
		return fmt.Errorf("unexpected extra arguments %v", positional[1:])
	}

	layout, err := paths.Resolve()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	if len(positional) == 0 {
		resp, err := ipc.CallAdmin(ctx, layout.AdminSockPath, ipc.AdminRequest{
			Type:          "get_mode",
			WorkspacePath: projectDir,
		})
		if err != nil {
			return fmt.Errorf("contact cagey daemon: %w", err)
		}
		if !resp.OK {
			return errors.New(resp.Err)
		}
		if asJSON {
			return writeJSON(resp.Data)
		}
		if m, ok := resp.Data.(map[string]any); ok {
			gm, _ := m["globalMode"].(string)
			gExp, _ := m["globalBypassExpiresAt"].(string)
			if !projectScope {
				if gExp != "" {
					fmt.Printf("%s (expires %s)\n", gm, gExp)
				} else {
					fmt.Println(gm)
				}
				return nil
			}
			pm, _ := m["projectMode"].(string)
			eff, _ := m["effectiveMode"].(string)
			pExp, _ := m["projectBypassExpiresAt"].(string)
			if pExp != "" {
				fmt.Printf("Project:   %s\nMode:      %s (expires %s)\nEffective: %s (global: %s)\n", projectDir, pm, pExp, eff, gm)
			} else {
				fmt.Printf("Project:   %s\nMode:      %s\nEffective: %s (global: %s)\n", projectDir, pm, eff, gm)
			}
			return nil
		}
		return writeJSON(resp.Data)
	}

	target := positional[0]
	resp, err := ipc.CallAdmin(ctx, layout.AdminSockPath, ipc.AdminRequest{
		Type:          "set_mode",
		WorkspacePath: projectDir,
		Mode:          target,
	})
	if err != nil {
		return fmt.Errorf("contact cagey daemon: %w", err)
	}
	if !resp.OK {
		return errors.New(resp.Err)
	}
	if asJSON {
		return writeJSON(resp.Data)
	}
	if projectScope {
		fmt.Printf("Project mode for %s set to %s\n", projectDir, target)
	} else {
		fmt.Printf("Global mode set to %s\n", target)
	}
	return nil
}

func cmdTrust(args []string) error {
	sub := "list"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		rest = args[1:]
	}

	layout, err := paths.Resolve()
	if err != nil {
		return err
	}

	switch sub {
	case "list":
		fs := flag.NewFlagSet("trust list", flag.ContinueOnError)
		ws := fs.String("workspace", "", "workspace directory (defaults to current directory; 'all' lists all projects)")
		asJSON := fs.Bool("json", false, "output JSON")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		targetWS := strings.TrimSpace(*ws)
		if targetWS == "" {
			targetWS, _ = os.Getwd()
		}
		if targetWS == "all" {
			targetWS = ""
		}

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if resp, err := ipc.CallAdmin(ctx, layout.AdminSockPath, ipc.AdminRequest{
			Type:          "get_project_trust",
			WorkspacePath: targetWS,
		}); err == nil && resp.OK {
			if *asJSON {
				return writeJSON(resp.Data)
			}
			return printTrustHuman(resp.Data)
		}

		eng, err := trust.NewEngine(trust.EngineOptions{Layout: layout})
		if err != nil {
			return err
		}
		defer eng.Close()
		var data any
		if targetWS == "" {
			data = eng.ListProjects()
		} else {
			data = eng.GetProjectProfile(targetWS)
		}
		if *asJSON {
			return writeJSON(data)
		}
		return printTrustHuman(data)

	case "revoke":
		fs := flag.NewFlagSet("trust revoke", flag.ContinueOnError)
		ws := fs.String("workspace", "", "workspace directory (defaults to current directory)")
		asJSON := fs.Bool("json", false, "output JSON")
		// Support positional grant ID either before or after flags
		var grantID string
		var flagArgs []string
		for i := 0; i < len(rest); i++ {
			a := rest[i]
			if (a == "--workspace" || a == "-workspace") && i+1 < len(rest) {
				flagArgs = append(flagArgs, a, rest[i+1])
				i++
			} else if strings.HasPrefix(a, "-") {
				flagArgs = append(flagArgs, a)
			} else if grantID == "" {
				grantID = a
			}
		}
		if err := fs.Parse(flagArgs); err != nil {
			return err
		}
		if grantID == "" {
			return errors.New("usage: cagey trust revoke <grant-id> [--workspace <dir>]")
		}
		targetWS := strings.TrimSpace(*ws)
		if targetWS == "" {
			targetWS, _ = os.Getwd()
		}

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if resp, err := ipc.CallAdmin(ctx, layout.AdminSockPath, ipc.AdminRequest{
			Type:          "revoke_project_grant",
			WorkspacePath: targetWS,
			GrantID:       grantID,
		}); err == nil {
			if !resp.OK {
				return errors.New(resp.Err)
			}
			if *asJSON {
				return writeJSON(resp.Data)
			}
			fmt.Printf("Revoked grant %s from %s\n", grantID, targetWS)
			return nil
		}

		eng, err := trust.NewEngine(trust.EngineOptions{Layout: layout})
		if err != nil {
			return err
		}
		defer eng.Close()
		cat, err := eng.RevokeProjectGrant(targetWS, grantID)
		if err != nil {
			return err
		}
		if *asJSON {
			return writeJSON(map[string]any{"category": cat, "grantId": grantID})
		}
		fmt.Printf("Revoked %s grant %s from %s\n", cat, grantID, targetWS)
		return nil

	case "reset":
		fs := flag.NewFlagSet("trust reset", flag.ContinueOnError)
		ws := fs.String("workspace", "", "workspace directory (defaults to current directory)")
		asJSON := fs.Bool("json", false, "output JSON")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		targetWS := strings.TrimSpace(*ws)
		if targetWS == "" {
			targetWS, _ = os.Getwd()
		}

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if resp, err := ipc.CallAdmin(ctx, layout.AdminSockPath, ipc.AdminRequest{
			Type:          "reset_project_trust",
			WorkspacePath: targetWS,
		}); err == nil {
			if !resp.OK {
				return errors.New(resp.Err)
			}
			if *asJSON {
				return writeJSON(map[string]any{"reset": true, "workspacePath": paths.RealPathClean(targetWS)})
			}
			fmt.Printf("Reset project %s back to strict zero-trust.\n", paths.RealPathClean(targetWS))
			return nil
		}

		eng, err := trust.NewEngine(trust.EngineOptions{Layout: layout})
		if err != nil {
			return err
		}
		defer eng.Close()
		if err := eng.ResetProject(targetWS); err != nil {
			return err
		}
		if *asJSON {
			return writeJSON(map[string]any{"reset": true, "workspacePath": paths.RealPathClean(targetWS)})
		}
		fmt.Printf("Reset project %s back to strict zero-trust.\n", paths.RealPathClean(targetWS))
		return nil

	default:
		return fmt.Errorf("unknown 'cagey trust' subcommand %q (valid: list, revoke, reset)", sub)
	}
}

func printTrustHuman(data any) error {
	raw, _ := json.Marshal(data)
	var single trust.ProjectProfile
	if err := json.Unmarshal(raw, &single); err == nil && single.WorkspaceID != "" {
		printSingleProject(single)
		return nil
	}
	var list []trust.ProjectProfile
	if err := json.Unmarshal(raw, &list); err == nil {
		if len(list) == 0 {
			fmt.Println("No project trust profiles configured (all folders at zero-trust).")
			return nil
		}
		for i, p := range list {
			if i > 0 {
				fmt.Println()
			}
			printSingleProject(p)
		}
		return nil
	}
	return writeJSON(data)
}

func printSingleProject(p trust.ProjectProfile) {
	fmt.Printf("Project: %s (%s)\n", p.WorkspacePath, p.WorkspaceID)
	projMode := string(p.EffectiveMode)
	if projMode == "" {
		projMode = string(p.Mode)
	}
	if projMode == "" {
		projMode = string(trust.ProjectModeSteady)
	}
	if p.BypassExpiresAt != "" {
		fmt.Printf("  Operating mode:      %s (expires %s)\n", projMode, p.BypassExpiresAt)
	} else {
		fmt.Printf("  Operating mode:      %s\n", projMode)
	}
	fmt.Printf("  .env* policy:        %s (%d direct file overrides)\n", nonEmpty(p.DotenvPolicy.Mode, "kernel-denied"), len(p.DotenvPolicy.DirectFiles))
	fmt.Printf("  L7 network rules:    %d\n", len(p.NetworkRules))
	for _, r := range p.NetworkRules {
		fmt.Printf("    - [%s] %-6s %-26s methods=%v path=%s\n", r.ID, r.Action, r.Match.Host, r.Match.Methods, nonEmpty(r.Match.Path, "/**"))
	}
	fmt.Printf("  .sb mounts:          %d\n", len(p.FilesystemMounts))
	for _, m := range p.FilesystemMounts {
		fmt.Printf("    - [%s] %-10s %s\n", m.ID, m.Mode, m.Path)
	}
	if p.Localhost != nil {
		fmt.Printf("  localhost grant:     [%s] mode=%s ports=%v\n", p.Localhost.ID, p.Localhost.Mode, p.Localhost.Ports)
	} else {
		fmt.Printf("  localhost grant:     none (locked to proxy only)\n")
	}
	fmt.Printf("  3rd-party MCP tools: %d\n", len(p.AllowedMCPTools))
	for _, m := range p.AllowedMCPTools {
		fmt.Printf("    - [%s] %s\n", m.ID, m.Entry)
	}
	fmt.Printf("  Credential bindings: %d\n", len(p.CredentialBindings))
	for _, c := range p.CredentialBindings {
		fmt.Printf("    - [%s] %s:%s -> %v\n", c.ID, c.Provider, c.Profile, c.Hosts)
	}
	fmt.Printf("  SSH hosts:           %d\n", len(p.SSHHosts))
	for _, s := range p.SSHHosts {
		fmt.Printf("    - [%s] %s:%d\n", s.ID, s.Host, s.Port)
	}
	fmt.Printf("  Host commands:       %d\n", len(p.HostCommands))
	for _, h := range p.HostCommands {
		fmt.Printf("    - [%s] (%s) %s\n", h.ID, h.Lifetime, strings.Join(h.ArgvPrefix, " "))
	}
}

func cmdRules(args []string) error {
	sub := "list"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		rest = args[1:]
	}

	layout, err := paths.Resolve()
	if err != nil {
		return err
	}

	switch sub {
	case "list":
		fs := flag.NewFlagSet("rules list", flag.ContinueOnError)
		asJSON := fs.Bool("json", false, "output JSON")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if resp, err := ipc.CallAdmin(ctx, layout.AdminSockPath, ipc.AdminRequest{Type: "list_rules"}); err == nil && resp.OK {
			if *asJSON {
				return writeJSON(resp.Data)
			}
			raw, _ := json.Marshal(resp.Data)
			var parsed struct {
				Persistent []trust.Rule `json:"persistent"`
				Ephemeral  []trust.Rule `json:"ephemeral"`
			}
			_ = json.Unmarshal(raw, &parsed)
			printRulesTable(parsed.Persistent, parsed.Ephemeral)
			return nil
		}
		eng, err := trust.NewEngine(trust.EngineOptions{Layout: layout})
		if err != nil {
			return err
		}
		defer eng.Close()
		pers, eph := eng.ListRules()
		if *asJSON {
			return writeJSON(map[string]any{"persistent": pers, "ephemeral": eph})
		}
		printRulesTable(pers, eph)
		return nil

	case "add":
		fs := flag.NewFlagSet("rules add", flag.ContinueOnError)
		id := fs.String("id", "", "unique rule ID")
		action := fs.String("action", "allow", "allow | deny | ask | passthrough")
		scope := fs.String("scope", "workspace", "workspace | global | harness")
		harnessName := fs.String("harness", "", "harness name")
		workspace := fs.String("workspace", "", "workspace directory path (defaults to cwd when scope=workspace)")
		host := fs.String("host", "", "host matcher (exact or *.domain)")
		port := fs.Int("port", 0, "optional port")
		methods := fs.String("method", "", "comma-separated HTTP methods")
		pathGlob := fs.String("path", "", "optional path glob")
		asJSON := fs.Bool("json", false, "output JSON")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		ws := strings.TrimSpace(*workspace)
		if strings.EqualFold(*scope, "workspace") && ws == "" {
			ws, _ = os.Getwd()
		}
		var methodList []string
		if *methods != "" {
			for _, m := range strings.Split(*methods, ",") {
				if t := strings.TrimSpace(m); t != "" {
					methodList = append(methodList, strings.ToUpper(t))
				}
			}
		}
		rule := trust.Rule{
			ID:     *id,
			Action: trust.Action(strings.ToLower(strings.TrimSpace(*action))),
			Scope: trust.RuleScope{
				Type:      trust.ScopeType(strings.ToLower(strings.TrimSpace(*scope))),
				Harness:   *harnessName,
				Workspace: ws,
			},
			Match: trust.RuleMatch{
				Host:    *host,
				Port:    *port,
				Methods: methodList,
				Path:    *pathGlob,
			},
		}

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if resp, err := ipc.CallAdmin(ctx, layout.AdminSockPath, ipc.AdminRequest{Type: "add_rule", Rule: &rule}); err == nil {
			if !resp.OK {
				return errors.New(resp.Err)
			}
			if *asJSON {
				return writeJSON(resp.Data)
			}
			fmt.Printf("Added rule (%s %s)\n", rule.Action, rule.Match.Host)
			return nil
		}
		eng, err := trust.NewEngine(trust.EngineOptions{Layout: layout})
		if err != nil {
			return err
		}
		defer eng.Close()
		added, err := eng.AddPersistentRule(rule)
		if err != nil {
			return err
		}
		if *asJSON {
			return writeJSON(added)
		}
		fmt.Printf("Added rule %s (%s %s)\n", added.ID, added.Action, added.Match.Host)
		return nil

	case "remove", "rm", "delete":
		asJSON := false
		var ruleID string
		for _, a := range rest {
			if a == "--json" || a == "-json" {
				asJSON = true
			} else if !strings.HasPrefix(a, "-") && ruleID == "" {
				ruleID = a
			}
		}
		if ruleID == "" {
			return errors.New("usage: cagey rules remove <rule-id> [--json]")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if resp, err := ipc.CallAdmin(ctx, layout.AdminSockPath, ipc.AdminRequest{Type: "remove_rule", RequestID: ruleID}); err == nil {
			if !resp.OK {
				return errors.New(resp.Err)
			}
			if asJSON {
				return writeJSON(resp.Data)
			}
			fmt.Printf("Removed rule %s\n", ruleID)
			return nil
		}
		eng, err := trust.NewEngine(trust.EngineOptions{Layout: layout})
		if err != nil {
			return err
		}
		defer eng.Close()
		removed, err := eng.RemoveRule(ruleID)
		if err != nil {
			return err
		}
		if asJSON {
			return writeJSON(removed)
		}
		fmt.Printf("Removed rule %s\n", removed.ID)
		return nil

	default:
		return fmt.Errorf("unknown 'cagey rules' subcommand %q (valid: list, add, remove)", sub)
	}
}

func printRulesTable(persistent, ephemeral []trust.Rule) {
	if len(persistent) == 0 && len(ephemeral) == 0 {
		fmt.Println("No global L7 rules configured (default project mode: steady 403).")
		return
	}
	for _, r := range persistent {
		fmt.Printf("%-24s [%-9s] %-11s host=%-24s methods=%v path=%s\n",
			r.ID, r.Scope.Type, r.Action, r.Match.Host, r.Match.Methods, nonEmpty(r.Match.Path, "/**"))
	}
	for _, r := range ephemeral {
		fmt.Printf("%-24s [%-9s] %-11s host=%-24s methods=%v path=%s (ephemeral)\n",
			r.ID, r.Scope.Type, r.Action, r.Match.Host, r.Match.Methods, nonEmpty(r.Match.Path, "/**"))
	}
}

func cmdLogs(args []string) error {
	fs := flag.NewFlagSet("logs", flag.ContinueOnError)
	timeline := fs.Bool("timeline", false, "interleave tool calls, HTTP requests, SSH events, and alerts")
	session := fs.String("session", "", "filter by session key or conversation ID")
	host := fs.String("host", "", "filter by destination host")
	blocked := fs.Bool("blocked", false, "show only blocked requests & alerts")
	limit := fs.Int("limit", 50, "maximum entries")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	layout, err := paths.Resolve()
	if err != nil {
		return err
	}
	st, err := store.OpenReadOnly(layout.DBPath)
	if err != nil {
		if os.IsNotExist(err) {
			if *asJSON {
				return writeJSON([]any{})
			}
			fmt.Println("No traffic logged yet.")
			return nil
		}
		return err
	}
	defer st.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if *timeline {
		events, err := st.GetSessionTimeline(ctx, *session, "", "", *limit)
		if err != nil {
			return err
		}
		if *asJSON {
			return writeJSON(events)
		}
		for _, ev := range events {
			switch ev.EventType {
			case "tool_call":
				if ev.ToolCall != nil {
					fmt.Printf("[%s] TOOL  %-7s %-20s %-8s %s\n", ev.Timestamp, ev.ToolCall.Harness, ev.ToolCall.ToolName, ev.ToolCall.Status, ev.ToolCall.TargetSummary)
				}
			case "http_request":
				if ev.HTTPRequest != nil {
					sc := 0
					if ev.HTTPRequest.StatusCode != nil {
						sc = *ev.HTTPRequest.StatusCode
					}
					fmt.Printf("[%s] HTTP  %-7s %-6s %s%s -> %d (%s)\n", ev.Timestamp, ev.HTTPRequest.Harness, ev.HTTPRequest.Method, ev.HTTPRequest.Host, ev.HTTPRequest.Path, sc, ev.HTTPRequest.Decision)
				}
			case "ssh_event":
				if ev.SSHEvent != nil {
					fmt.Printf("[%s] SSH   %-7s %-12s %s (%s)\n", ev.Timestamp, ev.SSHEvent.Harness, ev.SSHEvent.Kind, ev.SSHEvent.KeyFingerprint, ev.SSHEvent.Decision)
				}
			case "security_alert":
				if ev.SecurityAlert != nil {
					fmt.Printf("[%s] ALERT %-7s [%s] %s\n", ev.Timestamp, ev.SecurityAlert.Harness, ev.SecurityAlert.Severity, ev.SecurityAlert.Summary)
				}
			}
		}
		return nil
	}

	reqs, err := st.QueryRequests(ctx, store.QueryTrafficFilter{
		SessionKey:  *session,
		Host:        *host,
		BlockedOnly: *blocked,
		Limit:       *limit,
	})
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSON(reqs)
	}
	if len(reqs) == 0 {
		fmt.Println("No matching HTTP requests.")
		return nil
	}
	for _, r := range reqs {
		sc := 0
		if r.StatusCode != nil {
			sc = *r.StatusCode
		}
		fmt.Printf("#%-5d [%s] %-6s %-6s %s%s -> %d (%s, %s)\n",
			r.ID, r.Timestamp, r.Harness, r.Method, r.Host, r.Path, sc, r.Decision, r.DecisionSource)
	}
	return nil
}

func cmdSessions(args []string) error {
	sub := "list"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		rest = args[1:]
	}
	layout, err := paths.Resolve()
	if err != nil {
		return err
	}

	switch sub {
	case "list":
		fs := flag.NewFlagSet("sessions list", flag.ContinueOnError)
		harnessName := fs.String("harness", "", "filter by harness")
		query := fs.String("query", "", "search query")
		limit := fs.Int("limit", 50, "limit")
		asJSON := fs.Bool("json", false, "output JSON")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		st, err := store.OpenReadOnly(layout.DBPath)
		if err != nil {
			if os.IsNotExist(err) {
				if *asJSON {
					return writeJSON([]store.SessionSummary{})
				}
				fmt.Println("No sessions recorded yet.")
				return nil
			}
			return err
		}
		defer st.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		list, err := st.ListSessions(ctx, store.ListSessionsFilter{
			Limit:   *limit,
			Harness: *harnessName,
			Query:   *query,
		})
		if err != nil {
			return err
		}
		if *asJSON {
			return writeJSON(list)
		}
		for _, sm := range list {
			fmt.Printf("%-28s [%-6s] tools=%-3d reqs=%-3d alerts=%-2d ssh=%-2d key=%s\n",
				sm.DisplayName, sm.Harness, sm.ToolCallCount, sm.RequestCount, sm.AlertCount, sm.SSHEventCount, sm.SessionKey)
		}
		return nil

	case "label":
		if len(rest) < 2 {
			return errors.New("usage: cagey sessions label <session_key|conv_id> <label>")
		}
		st, err := store.Open(layout.DBPath)
		if err != nil {
			return err
		}
		defer st.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		n, err := st.SetSessionCustomLabel(ctx, rest[0], rest[1])
		if err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("no session matching %q", rest[0])
		}
		fmt.Printf("Updated session label %s -> %q\n", rest[0], rest[1])
		return nil
	default:
		return fmt.Errorf("unknown 'cagey sessions' subcommand %q", sub)
	}
}

func cmdProposals(args []string) error {
	sub := "list"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		rest = args[1:]
	}
	layout, err := paths.Resolve()
	if err != nil {
		return err
	}
	switch sub {
	case "list":
		fs := flag.NewFlagSet("proposals list", flag.ContinueOnError)
		status := fs.String("status", "", "pending | approved | dismissed")
		asJSON := fs.Bool("json", false, "output JSON")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		st, err := store.OpenReadOnly(layout.DBPath)
		if err != nil {
			if os.IsNotExist(err) {
				return writeJSON([]store.RuleProposal{})
			}
			return err
		}
		defer st.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		props, err := st.ListRuleProposals(ctx, *status)
		if err != nil {
			return err
		}
		if *asJSON {
			return writeJSON(props)
		}
		for _, p := range props {
			fmt.Printf("%-36s [%-9s] (%s) %s\n", p.ID, p.Status, p.ProposalKind, p.Rationale)
		}
		return nil

	case "approve", "dismiss":
		if len(rest) == 0 {
			return fmt.Errorf("usage: cagey proposals %s <proposal-id>", sub)
		}
		propID := rest[0]
		approve := sub == "approve"
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		resp, err := ipc.CallAdmin(ctx, layout.AdminSockPath, ipc.AdminRequest{
			Type:       "review_proposal",
			ProposalID: propID,
			Approve:    approve,
		})
		if err != nil {
			return err
		}
		if !resp.OK {
			return errors.New(resp.Err)
		}
		fmt.Printf("Proposal %s %sd.\n", propID, sub)
		return nil
	default:
		return fmt.Errorf("unknown 'cagey proposals' subcommand %q", sub)
	}
}

func cmdPending(args []string) error {
	fs := flag.NewFlagSet("pending", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	layout, err := paths.Resolve()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	resp, err := ipc.CallAdmin(ctx, layout.AdminSockPath, ipc.AdminRequest{Type: "list_pending"})
	if err != nil {
		return err
	}
	if !resp.OK {
		return errors.New(resp.Err)
	}
	if *asJSON {
		return writeJSON(resp.Data)
	}
	raw, _ := json.Marshal(resp.Data)
	var list []approval.PendingSnapshot
	_ = json.Unmarshal(raw, &list)
	if len(list) == 0 {
		fmt.Println("No pending approval prompts.")
		return nil
	}
	for _, p := range list {
		fmt.Printf("%s [%s] harness=%s session=%s target=%s %s%s (%ds remaining)\n",
			p.RequestID, p.Kind, p.Harness, p.SessionDisplayName, nonEmpty(p.Method, p.ToolName), nonEmpty(p.Host, p.Summary), p.Path, p.RemainingSeconds)
	}
	return nil
}

func cmdApprove(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: cagey approve <request-id> [--scope project|session|get-session|once]")
	}
	var reqID string
	scope := "project"
	for i := 0; i < len(args); i++ {
		if (args[i] == "--scope" || args[i] == "-scope") && i+1 < len(args) {
			i++
			scope = args[i]
		} else if !strings.HasPrefix(args[i], "-") && reqID == "" {
			reqID = args[i]
		}
	}
	var act approval.ResolveAction
	switch scope {
	case "project", "workspace":
		act = approval.ActionAllowProject
	case "session":
		act = approval.ActionAllowHostSession
	case "get-session":
		act = approval.ActionAllowGetSession
	case "once":
		act = approval.ActionAllowOnce
	default:
		return fmt.Errorf("invalid --scope %q", scope)
	}
	layout, err := paths.Resolve()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	resp, err := ipc.CallAdmin(ctx, layout.AdminSockPath, ipc.AdminRequest{
		Type:      "resolve_approval",
		RequestID: reqID,
		Resolution: &approval.Resolution{
			Action: act,
		},
	})
	if err != nil {
		return err
	}
	if !resp.OK {
		return errors.New(resp.Err)
	}
	fmt.Printf("Approved %s (%s)\n", reqID, act)
	return nil
}

func cmdDeny(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: cagey deny <request-id>")
	}
	reqID := args[0]
	layout, err := paths.Resolve()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	resp, err := ipc.CallAdmin(ctx, layout.AdminSockPath, ipc.AdminRequest{
		Type:      "resolve_approval",
		RequestID: reqID,
		Resolution: &approval.Resolution{
			Action: approval.ActionDenyOnce,
		},
	})
	if err != nil {
		return err
	}
	if !resp.OK {
		return errors.New(resp.Err)
	}
	fmt.Printf("Denied %s\n", reqID)
	return nil
}

func writeJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func nonEmpty(v, def string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return def
}
