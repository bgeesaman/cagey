package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/bgeesaman/cagey/internal/ca"
	"github.com/bgeesaman/cagey/internal/credproxy"
	"github.com/bgeesaman/cagey/internal/daemon"
	"github.com/bgeesaman/cagey/internal/harness"
	"github.com/bgeesaman/cagey/internal/hook"
	"github.com/bgeesaman/cagey/internal/ipc"
	"github.com/bgeesaman/cagey/internal/mcpserver"
	"github.com/bgeesaman/cagey/internal/paths"
	"github.com/bgeesaman/cagey/internal/trust"
)

func init() {
	subcommandHooks["init"] = cmdInit
	subcommandHooks["uninstall"] = cmdUninstall
	subcommandHooks["hook"] = cmdHook
	subcommandHooks["mcp"] = cmdMCP
	subcommandHooks["mcp-commit"] = cmdMCPCommit
	daemonAttachFns = append(daemonAttachFns, func(d *daemon.Daemon) error {
		d.AttachConversationSyncer(harness.NewConversationSyncer(d.Store()))
		return nil
	})
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	harnessFlag := fs.String("harness", "", "comma-separated harnesses (agy,claude,codex,omp,pi); empty = auto-detect")
	skipKeychain := fs.Bool("skip-keychain", false, "skip trusting Root CA in macOS Login Keychain (for CI/tests)")
	noDaemon := fs.Bool("no-daemon", false, "do not start cagey daemon automatically")
	binPath := fs.String("binary", "", "override cagey binary path written into hook/MCP configs")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	layout, err := paths.Resolve()
	if err != nil {
		return err
	}
	if err := layout.EnsureDirs(); err != nil {
		return err
	}
	if err := layout.EnsureConfigFile(); err != nil {
		return err
	}
	if err := trust.EnsureRulesFile(layout.RulesPath); err != nil {
		return err
	}
	if err := credproxy.EnsureCredentialsFile(layout.CredentialsPath); err != nil {
		return err
	}
	if _, err := ca.Ensure(layout); err != nil {
		return err
	}

	skipKC := *skipKeychain || os.Getenv("CAGEY_SKIP_KEYCHAIN") == "1"
	if !skipKC {
		if err := ca.TrustInLoginKeychain(layout.CACertPath); err != nil {
			return err
		}
	}

	cfg, err := paths.LoadConfig(layout.ConfigPath)
	if err != nil {
		return err
	}

	var explicitHarnesses []string
	if strings.TrimSpace(*harnessFlag) != "" {
		explicitHarnesses = strings.Split(*harnessFlag, ",")
	}

	rep, err := harness.Init(harness.InitOptions{
		Layout:       layout,
		Harnesses:    explicitHarnesses,
		CageyBinary:  *binPath,
		ProxyAddress: cfg.Address,
		SkipKeychain: skipKC,
	})
	if err != nil {
		return err
	}

	daemonStarted := false
	if !skipKC && !*noDaemon {
		if err := ensureBackgroundDaemon(layout, *binPath); err != nil {
			return err
		}
		daemonStarted = true
	}

	if *asJSON {
		return writeJSON(map[string]any{
			"home":                layout.Root,
			"caBundle":            layout.CABundlePath,
			"configuredHarnesses": rep.ConfiguredHarnesses,
			"daemonRunning":       daemonStarted,
		})
	}

	fmt.Printf("cagey initialized in %s\n", layout.Root)
	fmt.Printf("  CA bundle:            %s\n", layout.CABundlePath)
	fmt.Printf("  Configured harnesses: %s\n", strings.Join(rep.ConfiguredHarnesses, ", "))
	if daemonStarted {
		fmt.Println("  Daemon & cagey-ui:    running")
	}
	return nil
}

func ensureBackgroundDaemon(layout *paths.Layout, explicitBin string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	if resp, err := ipc.CallAdmin(ctx, layout.AdminSockPath, ipc.AdminRequest{Type: "status"}); err == nil && resp.OK {
		cancel()
		return nil
	}
	cancel()

	daemonBin := strings.TrimSpace(explicitBin)
	if daemonBin == "" {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		daemonBin = paths.RealPathClean(exe)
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
		return fmt.Errorf("start cagey daemon: %w", err)
	}
	_ = dCmd.Process.Release()
	if devNull != nil {
		_ = devNull.Close()
	}

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		pCtx, pCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		resp, err := ipc.CallAdmin(pCtx, layout.AdminSockPath, ipc.AdminRequest{Type: "status"})
		pCancel()
		if err == nil && resp.OK {
			return nil
		}
		time.Sleep(75 * time.Millisecond)
	}
	return fmt.Errorf("cagey daemon did not become ready at %s within 4s", layout.AdminSockPath)
}

func cmdUninstall(args []string) error {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	harnessFlag := fs.String("harness", "", "comma-separated harnesses (default: all)")
	skipKeychain := fs.Bool("skip-keychain", false, "skip removing Root CA from macOS Login Keychain")
	if err := fs.Parse(args); err != nil {
		return err
	}

	layout, err := paths.Resolve()
	if err != nil {
		return err
	}
	var targets []string
	if strings.TrimSpace(*harnessFlag) != "" {
		targets = strings.Split(*harnessFlag, ",")
	}
	removed, err := harness.Uninstall(harness.UninstallOptions{
		Layout:       layout,
		Harnesses:    targets,
		SkipKeychain: *skipKeychain,
	})
	if err != nil {
		return err
	}
	if !*skipKeychain {
		_ = ca.UntrustFromLoginKeychain(layout.CACertPath)
	}
	fmt.Printf("cagey uninstalled cleanly from: %s\n", strings.Join(removed, ", "))
	return nil
}

func cmdHook(args []string) error {
	fs := flag.NewFlagSet("hook", flag.ContinueOnError)
	harnessName := fs.String("harness", "agy", "target harness: agy | claude | codex | omp | pi")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return hook.Execute(os.Stdin, os.Stdout, hook.Options{
		Harness: *harnessName,
	})
}

func cmdMCP(args []string) error {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	harnessName := fs.String("harness", "", "coding harness name: agy | claude | codex | omp | pi")
	forensics := fs.Bool("forensics", false, "enable 10 forensic audit & reversible proposal tools instead of coding request_* tools")
	workspace := fs.String("workspace", "", "optional workspace path override")
	if err := fs.Parse(args); err != nil {
		return err
	}

	srv, err := mcpserver.New(mcpserver.Options{
		Harness:       *harnessName,
		ForensicsMode: *forensics,
		WorkspacePath: *workspace,
	})
	if err != nil {
		return err
	}
	return srv.Serve(context.Background(), os.Stdin, os.Stdout)
}

// cmdMCPCommit is an internal helper invoked by `extensions/pi/cagey.ts` to pre-screen and commit
// `request_*` or 3rd-party MCP grants after TUI `ctx.ui.confirm` (or via `cagey-ui` when headless).
func cmdMCPCommit(args []string) error {
	fs := flag.NewFlagSet("mcp-commit", flag.ContinueOnError)
	harnessName := fs.String("harness", "pi", "omp | pi")
	sessionID := fs.String("session", "default", "session ID")
	workspace := fs.String("workspace", "", "workspace root")
	toolName := fs.String("tool", "", "request_* tool name")
	allowMCP := fs.String("allow-mcp", "", "persist 3rd-party server:tool MCP grant")
	prescreenOnly := fs.Bool("prescreen-only", false, "validate request_* arguments without committing")
	tuiConfirmed := fs.Bool("tui-confirmed", false, "operator already confirmed via ctx.ui.confirm in TUI")
	if err := fs.Parse(args); err != nil {
		return err
	}

	layout, err := paths.Resolve()
	if err != nil {
		return err
	}
	ws := paths.RealPathClean(*workspace)
	if ws == "" {
		cwd, _ := os.Getwd()
		ws = paths.RealPathClean(cwd)
	}

	if strings.TrimSpace(*allowMCP) != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if resp, err := ipc.CallAdmin(ctx, layout.AdminSockPath, ipc.AdminRequest{
			Type:          "grant_project_mcp",
			WorkspacePath: ws,
			MCPGrant:      &trust.MCPToolGrant{Entry: *allowMCP, Rationale: "confirmed in TUI"},
		}); err == nil && resp.OK {
			return writeJSON(resp.Data)
		}
		eng, err := trust.NewEngine(trust.EngineOptions{Layout: layout})
		if err != nil {
			return err
		}
		defer eng.Close()
		g, err := eng.AddProjectMCPTool(ws, *allowMCP, "confirmed in TUI")
		if err != nil {
			return err
		}
		return writeJSON(g)
	}

	rawStdin, err := io.ReadAll(os.Stdin)
	if err != nil {
		return err
	}
	var toolArgs map[string]any
	if len(strings.TrimSpace(string(rawStdin))) > 0 {
		if err := json.Unmarshal(rawStdin, &toolArgs); err != nil {
			return err
		}
	}

	if *prescreenOnly {
		summary, denyReason := hook.PreScreenRequestTool(*toolName, toolArgs, ws, "", layout)
		if denyReason != "" {
			_ = writeJSON(map[string]any{"ok": false, "error": denyReason})
			return errors.New(denyReason)
		}
		return writeJSON(map[string]any{"ok": true, "summary": summary})
	}

	srv, err := mcpserver.New(mcpserver.Options{
		Layout:        layout,
		Harness:       *harnessName,
		WorkspacePath: ws,
		SessionID:     *sessionID,
	})
	if err != nil {
		return err
	}
	res, isErr, rpcErr := srv.CallCodingRequestTool(context.Background(), *toolName, toolArgs, *tuiConfirmed)
	if rpcErr != nil {
		_ = writeJSON(map[string]any{"error": rpcErr.Message})
		return errors.New(rpcErr.Message)
	}
	_ = writeJSON(res)
	if isErr {
		return errors.New("request tool rejected or denied")
	}
	return nil
}
