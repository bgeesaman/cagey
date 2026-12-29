package main

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/bgeesaman/cagey/internal/credproxy"
	"github.com/bgeesaman/cagey/internal/daemon"
	"github.com/bgeesaman/cagey/internal/ipc"
	"github.com/bgeesaman/cagey/internal/sshagent"
	"github.com/bgeesaman/cagey/internal/store"
)

func init() {
	subcommandHooks["ssh-proxy"] = cmdSSHProxy
	daemonAttachFns = append(daemonAttachFns, attachM2Subsystems)
}

func attachM2Subsystems(d *daemon.Daemon) error {
	credMgr, err := credproxy.NewManager(credproxy.Options{
		Layout: d.Layout(),
	})
	if err != nil {
		return fmt.Errorf("init credproxy: %w", err)
	}
	d.AttachCredentialProjector(credMgr)

	sshMgr := sshagent.NewManager(sshagent.Options{
		Layout:       d.Layout(),
		Trust:        d.TrustEngine(),
		Approval:     d.ApprovalManager(),
		Store:        d.Store(),
		HostAuthSock: os.Getenv("SSH_AUTH_SOCK"),
		HUD: sshagent.HUDCallbacks{
			OnTapPending: func(ev ipc.HardwareTapEvent) {
				d.IPCServer().BroadcastHardwareTapPending(ev)
			},
			OnTapCompleted: func(tapID string, allowed bool) {
				d.IPCServer().BroadcastHardwareTapCompleted(tapID, allowed)
			},
			OnSecurityAlert: func(al store.SecurityAlertRecord) {
				d.IPCServer().BroadcastSecurityAlert(al)
			},
		},
	})
	d.AttachSSHSubsystem(sshMgr.EnsureSessionSocket, sshMgr.HandleSSHConnect, sshMgr.Close)
	return nil
}

func cmdSSHProxy(args []string) error {
	var sessionID, harness, workspace string
	var positional []string

	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case (a == "--session" || a == "-session") && i+1 < len(args):
			i++
			sessionID = args[i]
		case strings.HasPrefix(a, "--session="):
			sessionID = strings.TrimPrefix(a, "--session=")
		case (a == "--harness" || a == "-harness") && i+1 < len(args):
			i++
			harness = args[i]
		case strings.HasPrefix(a, "--harness="):
			harness = strings.TrimPrefix(a, "--harness=")
		case (a == "--workspace" || a == "-workspace") && i+1 < len(args):
			i++
			workspace = args[i]
		case strings.HasPrefix(a, "--workspace="):
			workspace = strings.TrimPrefix(a, "--workspace=")
		case strings.HasPrefix(a, "-"):
			return fmt.Errorf("unknown ssh-proxy flag %q", a)
		default:
			positional = append(positional, a)
		}
	}

	if len(positional) != 2 {
		return errors.New("usage: cagey ssh-proxy [--session <id>] [--harness <h>] <host> <port>")
	}
	port, err := strconv.Atoi(positional[1])
	if err != nil || port <= 0 || port > 65535 {
		return fmt.Errorf("invalid port %q", positional[1])
	}

	return sshagent.RunSSHProxy(sshagent.ProxyTunnelOptions{
		SessionID: sessionID,
		Harness:   harness,
		Workspace: workspace,
		Host:      positional[0],
		Port:      port,
	})
}
