package daemon

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bgeesaman/cagey/internal/approval"
	"github.com/bgeesaman/cagey/internal/ca"
	"github.com/bgeesaman/cagey/internal/harness"
	"github.com/bgeesaman/cagey/internal/ipc"
	"github.com/bgeesaman/cagey/internal/paths"
	"github.com/bgeesaman/cagey/internal/procinfo"
	"github.com/bgeesaman/cagey/internal/proxy"
	"github.com/bgeesaman/cagey/internal/seatbelt"
	"github.com/bgeesaman/cagey/internal/store"
	"github.com/bgeesaman/cagey/internal/supervisor"
	"github.com/bgeesaman/cagey/internal/trust"
)

type ConversationSyncer interface {
	ObserveArtifactDir(convID, artifactDir string)
	ObserveEndpoint(convID, lsAddress, csrfToken string)
	SyncNow(ctx context.Context)
	ForceSyncNow(ctx context.Context)
	Close()
}

// CredentialProjector prepares 1:1 synthetic credential environment vars and shims for a session (wired in M2).
type CredentialProjector interface {
	proxy.CredentialInterceptor
	PrepareSessionCredentials(ctx context.Context, sessionID, workspacePath, sessionPublicDir string, bindings []trust.CredentialBinding) (map[string]string, error)
}

// SSHAgentCoordinator manages session-scoped filtered ssh-agent sockets and ssh-proxy CONNECT tunnels (wired in M2).
type SSHAgentCoordinator interface {
	EnsureSessionSocket(sessionID, sessionKey, harness, workspacePath string) (string, error)
	HandleSSHConnect(clientConn any, connectReq any, host string, port int, attr proxy.ConnAttribution)
	Close() error
}

const (
	maxExecTickets        = 4096
	maxSessionProxyTokens = 4096
)

type execTicket struct {
	SessionKey    string
	Harness       string
	SessionID     string
	ToolCallID    string
	WorkspacePath string
	Cwd           string
}

type activeSessionState struct {
	SessionID           string
	Harness             string
	WorkspacePath       string
	SessionTmpDir       string
	DetectedControlPort int
}

type Options struct {
	Layout              *paths.Layout
	ConfigOverride      *paths.Config
	Resolver            procinfo.Resolver
	ExtraUpstreamRoots  *x509.CertPool
	ConvSyncer          ConversationSyncer
	CredProjector       CredentialProjector
	CageyBinaryPath     string
	UserHomeOverride    string
	SuperviseUI         bool
	UIBinaryPath        string
}

type Daemon struct {
	layout          *paths.Layout
	cfg             paths.Config
	authority       *ca.Authority
	store           *store.Store
	trustEng        *trust.Engine
	approvalMgr     *approval.Manager
	correlator      *proxy.Correlator
	proxySrv        *proxy.Server
	ipcSrv          *ipc.Server
	convSyncer      ConversationSyncer
	credProjector   CredentialProjector
	sshEnsureFn     func(sessionID, sessionKey, harness, workspacePath string) (string, error)
	sshCloseFn      func() error
	uiSup           *supervisor.Supervisor
	cageyBinPath    string
	userHome        string

	sessMu                 sync.Mutex
	activeSessions         map[string]activeSessionState
	sessionProxyTokens     map[string]string
	sessionProxyTokenOrder []string
	controlPorts           map[int]struct{}
	cfgMu           sync.Mutex
	execMu          sync.Mutex
	execTickets     map[string]execTicket
	execTicketOrder []string

	stopCh   chan struct{}
	closeOne sync.Once
	wg       sync.WaitGroup
}

func New(opts Options) (*Daemon, error) {
	layout := opts.Layout
	if layout == nil {
		var err error
		layout, err = paths.Resolve()
		if err != nil {
			return nil, err
		}
	}
	if err := layout.EnsureDirs(); err != nil {
		return nil, err
	}
	if err := layout.EnsureConfigFile(); err != nil {
		return nil, err
	}

	var cfg paths.Config
	if opts.ConfigOverride != nil {
		cfg = *opts.ConfigOverride
		cfg.Normalize()
	} else {
		var err error
		cfg, err = paths.LoadConfig(layout.ConfigPath)
		if err != nil {
			return nil, err
		}
	}

	auth, err := ca.Ensure(layout)
	if err != nil {
		return nil, err
	}
	st, err := store.Open(layout.DBPath)
	if err != nil {
		return nil, err
	}

	resolver := opts.Resolver
	if resolver == nil {
		resolver = procinfo.NewDefaultResolver()
	}

	cageyBin := opts.CageyBinaryPath
	if cageyBin == "" {
		if selfExe, err := os.Executable(); err == nil {
			cageyBin = paths.RealPathClean(selfExe)
		}
	}

	defMode, err := trust.ParseProjectMode(cfg.DefaultProjectMode)
	if err != nil || defMode == trust.ProjectModeBypass {
		defMode = trust.ProjectModeSteady
	}

	d := &Daemon{
		layout:         layout,
		cfg:            cfg,
		authority:      auth,
		store:          st,
		correlator:     proxy.NewCorrelator(),
		convSyncer:     opts.ConvSyncer,
		credProjector:  opts.CredProjector,
		cageyBinPath:   cageyBin,
		userHome:       opts.UserHomeOverride,
		activeSessions:     make(map[string]activeSessionState),
		sessionProxyTokens: make(map[string]string),
		controlPorts:       make(map[int]struct{}),
		execTickets:    make(map[string]execTicket),
		stopCh:         make(chan struct{}),
	}

	trustEng, err := trust.NewEngine(trust.EngineOptions{
		Layout:             layout,
		DefaultProjectMode: defMode,
		OnChange: func() {
			if d.ipcSrv != nil {
				d.ipcSrv.BroadcastStateSnapshot()
			}
		},
		OnProjectChange: func(workspacePath string) {
			d.recompileSessionsForWorkspace(workspacePath)
		},
	})
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	d.trustEng = trustEng

	d.approvalMgr = approval.NewManager(
		trustEng,
		time.Duration(cfg.Approval.TimeoutSeconds)*time.Second,
		approval.EventCallbacks{
			OnApprovalRequested: func(snap approval.PendingSnapshot) {
				if d.ipcSrv != nil {
					d.ipcSrv.BroadcastApprovalRequested(snap)
					d.ipcSrv.BroadcastStateSnapshot()
				}
			},
			OnApprovalDismissed: func(requestID string, resolvedBy string) {
				if d.ipcSrv != nil {
					d.ipcSrv.BroadcastApprovalDismissed(requestID, resolvedBy)
					d.ipcSrv.BroadcastStateSnapshot()
				}
			},
		},
	)
	d.approvalMgr.SetToolTimeout(time.Duration(cfg.Approval.ToolTimeoutSeconds) * time.Second)

	d.ipcSrv = ipc.NewServer(layout.AdminSockPath, layout.UISockPath, d)

	var ci proxy.CredentialInterceptor
	if opts.CredProjector != nil {
		ci = opts.CredProjector
	}

	proxySrv, err := proxy.NewServer(proxy.Options{
		Config:             cfg,
		Authority:          auth,
		Trust:              trustEng,
		Approval:           d.approvalMgr,
		Store:              st,
		Resolver:           resolver,
		Correlator:         d.correlator,
		CredInterceptor:    ci,
		ExtraUpstreamRoots: opts.ExtraUpstreamRoots,
		OnSecurityAlert: func(alert store.SecurityAlertRecord) {
			if d.ipcSrv != nil {
				d.ipcSrv.BroadcastSecurityAlert(alert)
			}
		},
		OnMetadataDiscovery: func(convID, lsAddress, csrfToken string) {
			if d.convSyncer != nil {
				d.convSyncer.ObserveEndpoint(convID, lsAddress, csrfToken)
			}
		},
	})
	if err != nil {
		_ = trustEng.Close()
		_ = st.Close()
		return nil, err
	}
	d.proxySrv = proxySrv

	if opts.SuperviseUI {
		d.uiSup = supervisor.New(supervisor.Options{
			CageyHome:    layout.Root,
			UIBinaryPath: opts.UIBinaryPath,
		})
	}
	return d, nil
}

// AttachConversationSyncer wires Antigravity ConversationService title synchronization.
func (d *Daemon) AttachConversationSyncer(cs ConversationSyncer) {
	d.convSyncer = cs
}

// AttachCredentialProjector wires Milestone 2's L7 Credential Proxy into both PrepareExec and ProxyServer.
func (d *Daemon) AttachCredentialProjector(cp CredentialProjector) {
	d.credProjector = cp
	d.proxySrv.SetCredentialInterceptor(cp)
}

// AttachSSHSubsystem wires Milestone 2's filtered ssh-agent proxy and ssh-proxy CONNECT handler.
func (d *Daemon) AttachSSHSubsystem(
	ensureFn func(sessionID, sessionKey, harness, workspacePath string) (string, error),
	connectFn proxy.SSHConnectFunc,
	closeFn func() error,
) {
	d.sshEnsureFn = ensureFn
	d.sshCloseFn = closeFn
	d.proxySrv.SetSSHConnectHandler(connectFn)
}

func (d *Daemon) Start() error {
	if err := d.layout.VerifySecurity(true); err != nil {
		return err
	}
	_ = d.store.PruneOlderThan(context.Background(), d.cfg.Logging.RetentionDays)

	if err := d.proxySrv.Start(); err != nil {
		return err
	}
	if err := d.ipcSrv.Start(); err != nil {
		_ = d.proxySrv.Close()
		return err
	}
	_ = paths.WritePrivateFile(d.layout.DaemonPIDPath, []byte(strconv.Itoa(os.Getpid())+"\n"))

	harness.RefreshExistingPiExtensions(d.cageyBinPath, d.userHome)
	harness.RefreshExistingHookTimeouts(d.userHome)

	if d.uiSup != nil {
		d.uiSup.Start()
	}

	if d.convSyncer != nil {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			d.convSyncer.ForceSyncNow(ctx)
		}()
	}

	d.wg.Add(1)
	go d.maintenanceLoop()
	return nil
}

func (d *Daemon) maintenanceLoop() {
	defer d.wg.Done()
	pruneTicker := time.NewTicker(1 * time.Hour)
	defer pruneTicker.Stop()

	modeWatchTicker := time.NewTicker(1 * time.Second)
	defer modeWatchTicker.Stop()

	syncTicker := time.NewTicker(4 * time.Second)
	defer syncTicker.Stop()

	coverageTicker := time.NewTicker(30 * time.Second)
	defer coverageTicker.Stop()
	lastCoverageDigest := d.harnessCoverageDigest()

	for {
		select {
		case <-d.stopCh:
			return
		case <-pruneTicker.C:
			_ = d.store.PruneOlderThan(context.Background(), d.cfg.Logging.RetentionDays)
		case <-modeWatchTicker.C:
			if d.trustEng.ExpireStaleBypasses() {
				d.ipcSrv.BroadcastStateSnapshot()
			}
		case <-coverageTicker.C:
			if dig := d.harnessCoverageDigest(); dig != lastCoverageDigest {
				lastCoverageDigest = dig
				d.ipcSrv.BroadcastStateSnapshot()
			}
		case <-syncTicker.C:
			if d.convSyncer != nil && d.ipcSrv.HasUIClients() {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				d.convSyncer.SyncNow(ctx)
				cancel()
			}
		}
	}
}

func (d *Daemon) Close() error {
	d.closeOne.Do(func() {
		close(d.stopCh)
		_ = os.Remove(d.layout.DaemonPIDPath)
		if d.uiSup != nil {
			_ = d.uiSup.Close()
		}
		if d.convSyncer != nil {
			d.convSyncer.Close()
		}
		if d.sshCloseFn != nil {
			_ = d.sshCloseFn()
		}
		d.approvalMgr.Close()
		_ = d.proxySrv.Close()
		_ = d.ipcSrv.Close()
		_ = d.trustEng.Close()
		d.wg.Wait()
		_ = d.store.Close()
	})
	return nil
}

func (d *Daemon) Layout() *paths.Layout              { return d.layout }
func (d *Daemon) Authority() *ca.Authority           { return d.authority }
func (d *Daemon) Store() *store.Store                { return d.store }
func (d *Daemon) TrustEngine() *trust.Engine         { return d.trustEng }
func (d *Daemon) ApprovalManager() *approval.Manager { return d.approvalMgr }
func (d *Daemon) ProxyServer() *proxy.Server         { return d.proxySrv }
func (d *Daemon) IPCServer() *ipc.Server             { return d.ipcSrv }
func (d *Daemon) ActiveListeners() []string          { return d.proxySrv.ActiveListeners() }
func (d *Daemon) BypassDefaultMinutes() int          { return trust.ClampBypassMinutes(d.cfg.Bypass.DefaultMinutes) }

func (d *Daemon) HarnessCoverage() []harness.HarnessCoverage {
	d.cfgMu.Lock()
	ignored := append([]string(nil), d.cfg.IgnoredHarnesses...)
	d.cfgMu.Unlock()

	cov, err := harness.CheckCoverage(harness.CoverageOptions{
		IgnoredHarnesses: ignored,
		UserHomeOverride: d.userHome,
	})
	if err != nil {
		return nil
	}
	return cov
}

func (d *Daemon) harnessCoverageDigest() string {
	var sb strings.Builder
	for _, c := range d.HarnessCoverage() {
		sb.WriteString(c.Harness)
		sb.WriteByte(':')
		if c.Installed {
			sb.WriteByte('1')
		} else {
			sb.WriteByte('0')
		}
		if c.Protected {
			sb.WriteByte('1')
		} else {
			sb.WriteByte('0')
		}
		if c.Ignored {
			sb.WriteByte('1')
		} else {
			sb.WriteByte('0')
		}
		sb.WriteByte(';')
	}
	return sb.String()
}

func isValidSupportedHarness(name string) (string, bool) {
	nh := strings.ToLower(strings.TrimSpace(name))
	for _, s := range harness.AllSupportedHarnesses {
		if nh == s {
			return nh, true
		}
	}
	return "", false
}

func (d *Daemon) ProtectHarness(harnessName string) error {
	nh, ok := isValidSupportedHarness(harnessName)
	if !ok {
		return fmt.Errorf("unsupported harness %q", harnessName)
	}
	_, err := harness.Init(harness.InitOptions{
		Layout:       d.layout,
		Harnesses:    []string{nh},
		CageyBinary:  d.cageyBinPath,
		ProxyAddress: d.proxySrv.Addr(),
		SkipKeychain: true,
	})
	if err != nil {
		return err
	}
	_ = d.SetHarnessIgnored(nh, false)
	return nil
}

func (d *Daemon) SetHarnessIgnored(harnessName string, ignored bool) error {
	nh, ok := isValidSupportedHarness(harnessName)
	if !ok {
		return fmt.Errorf("unsupported harness %q", harnessName)
	}
	d.cfgMu.Lock()
	defer d.cfgMu.Unlock()

	filtered := make([]string, 0, len(d.cfg.IgnoredHarnesses)+1)
	for _, existing := range d.cfg.IgnoredHarnesses {
		eh := strings.ToLower(strings.TrimSpace(existing))
		if eh != "" && eh != nh {
			filtered = append(filtered, eh)
		}
	}
	if ignored {
		filtered = append(filtered, nh)
	}
	d.cfg.IgnoredHarnesses = filtered
	return paths.SaveConfig(d.layout.ConfigPath, d.cfg)
}

func (d *Daemon) ReloadConfigIgnoredHarnesses() {
	if loaded, err := paths.LoadConfig(d.layout.ConfigPath); err == nil {
		d.cfgMu.Lock()
		d.cfg.IgnoredHarnesses = loaded.IgnoredHarnesses
		d.cfgMu.Unlock()
	}
}

func (d *Daemon) compactExecTicketOrderLocked() {
	if len(d.execTicketOrder) < 2*maxExecTickets {
		return
	}
	live := make([]string, 0, len(d.execTickets))
	for _, tok := range d.execTicketOrder {
		if _, ok := d.execTickets[tok]; ok {
			live = append(live, tok)
		}
	}
	d.execTicketOrder = live
}

func (d *Daemon) storeExecTicket(token string, t execTicket) {
	token = strings.TrimSpace(token)
	if token == "" {
		return
	}
	d.execMu.Lock()
	defer d.execMu.Unlock()
	if _, exists := d.execTickets[token]; !exists {
		for len(d.execTickets) >= maxExecTickets && len(d.execTicketOrder) > 0 {
			oldest := d.execTicketOrder[0]
			d.execTicketOrder[0] = ""
			d.execTicketOrder = d.execTicketOrder[1:]
			delete(d.execTickets, oldest)
		}
		d.execTicketOrder = append(d.execTicketOrder, token)
	}
	d.execTickets[token] = t
	d.compactExecTicketOrderLocked()
}

func (d *Daemon) takeExecTicket(token string) (execTicket, bool) {
	token = strings.TrimSpace(token)
	if token == "" {
		return execTicket{}, false
	}
	d.execMu.Lock()
	defer d.execMu.Unlock()
	t, ok := d.execTickets[token]
	if ok {
		delete(d.execTickets, token)
		d.compactExecTicketOrderLocked()
	}
	return t, ok
}

func (d *Daemon) dropExecTicketsByToolCall(sessionKey, toolCallID string) {
	toolCallID = strings.TrimSpace(toolCallID)
	sessionKey = strings.TrimSpace(sessionKey)
	if toolCallID == "" {
		return
	}
	scopedID := store.ScopedToolCallID(sessionKey, toolCallID)
	d.execMu.Lock()
	defer d.execMu.Unlock()
	for tok, t := range d.execTickets {
		if sessionKey != "" && t.SessionKey != "" && t.SessionKey != sessionKey {
			continue
		}
		if t.ToolCallID == toolCallID || (scopedID != "" && t.ToolCallID == scopedID) {
			delete(d.execTickets, tok)
		}
	}
	d.compactExecTicketOrderLocked()
}

// PrepareExec compiles or refreshes `convs/<session-id>/sandbox.sb`, prepares synthetic credentials
// and filtered ssh-agent socket, and returns the execution configuration to `cagey exec`.
func (d *Daemon) PrepareExec(ctx context.Context, req ipc.PrepareExecRequest) (ipc.PrepareExecResponse, error) {
	var resolvedSessionKey string
	if tok := strings.TrimSpace(req.ExecToken); tok != "" {
		t, ok := d.takeExecTicket(tok)
		if ok {
			consumed, err := d.store.ConsumeExecTokenFast(ctx, tok)
			if err != nil {
				return ipc.PrepareExecResponse{}, fmt.Errorf("consume cagey exec token %q: %w", tok, err)
			}
			if !consumed {
				return ipc.PrepareExecResponse{}, fmt.Errorf("unknown, expired, or already-consumed cagey exec token %q (fail-closed)", tok)
			}
		} else {
			rec, found, err := d.store.ConsumeExecToken(ctx, tok)
			if err != nil {
				return ipc.PrepareExecResponse{}, fmt.Errorf("lookup cagey exec token %q: %w", tok, err)
			}
			if !found || rec == nil {
				return ipc.PrepareExecResponse{}, fmt.Errorf("unknown or already-consumed cagey exec token %q (fail-closed)", tok)
			}
			t = execTicket{
				SessionKey:    rec.SessionKey,
				Harness:       rec.Harness,
				SessionID:     rec.ConversationID,
				ToolCallID:    rec.ToolCallID,
				WorkspacePath: rec.WorkspacePath,
				Cwd:           rec.Cwd,
			}
		}

		tHarness := strings.TrimSpace(t.Harness)
		tSess := strings.TrimSpace(t.SessionID)
		tTC := strings.TrimSpace(t.ToolCallID)
		tWS := paths.RealPathClean(t.WorkspacePath)
		tCwd := paths.RealPathClean(t.Cwd)

		if tWS == "" {
			return ipc.PrepareExecResponse{}, fmt.Errorf("exec token %q has empty workspace attribution (fail-closed)", tok)
		}

		if reqH := strings.TrimSpace(req.Harness); reqH != "" && tHarness != "" && reqH != tHarness {
			return ipc.PrepareExecResponse{}, fmt.Errorf("exec token attribution mismatch on harness (%q != %q) (fail-closed)", reqH, tHarness)
		}
		if reqS := strings.TrimSpace(req.SessionID); reqS != "" {
			if tSess != "" && reqS != tSess {
				return ipc.PrepareExecResponse{}, fmt.Errorf("exec token attribution mismatch on session (%q != %q) (fail-closed)", reqS, tSess)
			}
			if tSess == "" && reqS != "default" {
				return ipc.PrepareExecResponse{}, fmt.Errorf("exec token attribution mismatch on session (%q != \"default\") (fail-closed)", reqS)
			}
		}
		if reqTC := strings.TrimSpace(req.ToolCallID); reqTC != "" && tTC != "" && reqTC != tTC && store.ScopedToolCallID(t.SessionKey, reqTC) != tTC {
			return ipc.PrepareExecResponse{}, fmt.Errorf("exec token attribution mismatch on toolCallId (%q != %q) (fail-closed)", reqTC, tTC)
		}
		if reqWS := paths.RealPathClean(req.WorkspacePath); reqWS != "" && tWS != "" && reqWS != tWS {
			return ipc.PrepareExecResponse{}, fmt.Errorf("exec token attribution mismatch on workspacePath (%q != %q) (fail-closed)", reqWS, tWS)
		}
		if reqCwd := paths.RealPathClean(req.Cwd); reqCwd != "" && tCwd != "" && reqCwd != tCwd {
			return ipc.PrepareExecResponse{}, fmt.Errorf("exec token attribution mismatch on cwd (%q != %q) (fail-closed)", reqCwd, tCwd)
		}

		if tHarness != "" {
			req.Harness = tHarness
		}
		if tSess != "" {
			req.SessionID = tSess
		} else {
			req.SessionID = "default"
		}
		if tTC != "" {
			req.ToolCallID = tTC
		}
		if tWS != "" {
			req.WorkspacePath = tWS
		}
		if tCwd != "" {
			req.Cwd = tCwd
		}
		resolvedSessionKey = strings.TrimSpace(t.SessionKey)
	}

	sessionID := strings.TrimSpace(req.SessionID)
	if sessionID == "" {
		sessionID = "default"
	}
	harnessName := strings.TrimSpace(req.Harness)
	if harnessName == "" {
		harnessName = "agy"
	}
	ws := paths.RealPathClean(req.WorkspacePath)
	if ws == "" {
		ws = paths.RealPathClean(req.Cwd)
	}
	if ws == "" {
		return ipc.PrepareExecResponse{}, errors.New("workspacePath or cwd is required for cagey exec")
	}
	execCwd := paths.RealPathClean(req.Cwd)
	if execCwd == "" {
		execCwd = ws
	}

	sessionKey := resolvedSessionKey
	if sessionKey == "" {
		sessionKey = fmt.Sprintf("%s:conv:%s", harnessName, sessionID)
	}
	_ = d.store.UpsertSession(ctx, store.SessionUpsert{
		SessionKey:     sessionKey,
		Harness:        harnessName,
		ConversationID: sessionID,
		WorkspacePath:  ws,
	})
	if d.convSyncer != nil && (req.LSAddress != "" || req.CSRFToken != "") {
		d.convSyncer.ObserveEndpoint(sessionID, req.LSAddress, req.CSRFToken)
	}

	d.sessMu.Lock()
	if req.DetectedControlPort > 0 {
		d.controlPorts[req.DetectedControlPort] = struct{}{}
	}
	blockedPorts := make([]int, 0, len(d.controlPorts))
	for p := range d.controlPorts {
		blockedPorts = append(blockedPorts, p)
	}
	d.sessMu.Unlock()

	prof := d.trustEng.GetProjectProfile(ws)
	sbPath, tmpDir, err := seatbelt.CompileAndWrite(seatbelt.CompileInput{
		SessionID:         sessionID,
		Layout:            d.layout,
		UserHome:          d.userHome,
		WorkspaceRoots:    []string{ws},
		ProxyPort:         d.proxySrv.Port(),
		CageyBinaryPath:   d.cageyBinPath,
		Project:           &prof,
		BlockedLocalPorts: blockedPorts,
	})
	if err != nil {
		return ipc.PrepareExecResponse{}, fmt.Errorf("compile sandbox.sb: %w", err)
	}

	d.sessMu.Lock()
	d.activeSessions[sessionID] = activeSessionState{
		SessionID:           sessionID,
		Harness:             harnessName,
		WorkspacePath:       ws,
		SessionTmpDir:       tmpDir,
		DetectedControlPort: req.DetectedControlPort,
	}
	d.sessMu.Unlock()

	if d.correlator != nil {
		d.correlator.Start(req.ToolCallID, sessionKey, sessionID, harnessName, ws, execCwd, "exec")
	}

	pubDir := d.layout.SessionPublicDir(sessionID)
	sshSock := d.layout.SessionSSHAgentSock(sessionID)
	if d.sshEnsureFn != nil {
		if sock, sErr := d.sshEnsureFn(sessionID, sessionKey, harnessName, ws); sErr == nil && sock != "" {
			sshSock = sock
		}
	}

	var synthEnv map[string]string
	if d.credProjector != nil && len(prof.CredentialBindings) > 0 {
		envMap, cErr := d.credProjector.PrepareSessionCredentials(ctx, sessionID, ws, pubDir, prof.CredentialBindings)
		if cErr != nil {
			return ipc.PrepareExecResponse{}, fmt.Errorf("prepare synthetic credentials: %w", cErr)
		}
		synthEnv = envMap
	}
	synthEnv = projectSafeGitCommitEnv(d.userHome, ws, pubDir, synthEnv)
	_ = projectKnownHosts(d.userHome, ws, pubDir, prof)

	proxyTok := d.ensureSessionProxyToken(sessionKey, sessionID, harnessName, ws)

	return ipc.PrepareExecResponse{
		SessionID:          sessionID,
		Harness:            harnessName,
		ToolCallID:         req.ToolCallID,
		WorkspacePath:      ws,
		Cwd:                execCwd,
		SandboxProfilePath: sbPath,
		SessionTmpDir:      tmpDir,
		SessionPublicDir:   pubDir,
		ProxyAddress:       d.proxySrv.Addr(),
		CABundlePath:       d.layout.CABundlePath,
		SSHAgentSockPath:   sshSock,
		HasLocalhostGrant:  prof.Localhost != nil && prof.Localhost.Mode != "",
		ProxyToken:         proxyTok,
		SyntheticEnv:       synthEnv,
	}, nil
}

func (d *Daemon) ensureSessionProxyToken(sessionKey, sessionID, harnessName, ws string) string {
	cacheKey := sessionKey + "\x00" + ws
	d.sessMu.Lock()
	if d.sessionProxyTokens == nil {
		d.sessionProxyTokens = make(map[string]string)
	}
	tok, exists := d.sessionProxyTokens[cacheKey]
	if exists && tok != "" {
		for i, k := range d.sessionProxyTokenOrder {
			if k == cacheKey {
				copy(d.sessionProxyTokenOrder[i:], d.sessionProxyTokenOrder[i+1:])
				d.sessionProxyTokenOrder[len(d.sessionProxyTokenOrder)-1] = cacheKey
				break
			}
		}
	} else {
		var raw [16]byte
		if _, err := rand.Read(raw[:]); err == nil {
			tok = hex.EncodeToString(raw[:])
			for len(d.sessionProxyTokens) >= maxSessionProxyTokens && len(d.sessionProxyTokenOrder) > 0 {
				oldest := d.sessionProxyTokenOrder[0]
				copy(d.sessionProxyTokenOrder, d.sessionProxyTokenOrder[1:])
				last := len(d.sessionProxyTokenOrder) - 1
				d.sessionProxyTokenOrder[last] = ""
				d.sessionProxyTokenOrder = d.sessionProxyTokenOrder[:last]
				delete(d.sessionProxyTokens, oldest)
			}
			d.sessionProxyTokenOrder = append(d.sessionProxyTokenOrder, cacheKey)
			d.sessionProxyTokens[cacheKey] = tok
		}
	}
	d.sessMu.Unlock()

	if tok != "" && d.proxySrv != nil {
		d.proxySrv.RegisterProxyToken(tok, proxy.ProxyTokenBinding{
			SessionKey:    sessionKey,
			SessionID:     sessionID,
			Harness:       harnessName,
			WorkspacePath: ws,
		})
	}
	return tok
}

func (d *Daemon) recompileSessionsForWorkspace(workspacePath string) {
	ws := paths.RealPathClean(workspacePath)
	if ws == "" {
		return
	}
	d.sessMu.Lock()
	var targets []activeSessionState
	for _, st := range d.activeSessions {
		if st.WorkspacePath == ws {
			targets = append(targets, st)
		}
	}
	blockedPorts := make([]int, 0, len(d.controlPorts))
	for p := range d.controlPorts {
		blockedPorts = append(blockedPorts, p)
	}
	d.sessMu.Unlock()

	if len(targets) == 0 {
		return
	}
	prof := d.trustEng.GetProjectProfile(ws)
	for _, st := range targets {
		_, _, _ = seatbelt.CompileAndWrite(seatbelt.CompileInput{
			SessionID:         st.SessionID,
			Layout:            d.layout,
			UserHome:          d.userHome,
			WorkspaceRoots:    []string{st.WorkspacePath},
			SessionTmpDir:     st.SessionTmpDir,
			ProxyPort:         d.proxySrv.Port(),
			CageyBinaryPath:   d.cageyBinPath,
			Project:           &prof,
			BlockedLocalPorts: blockedPorts,
		})
		_ = projectKnownHosts(d.userHome, st.WorkspacePath, d.layout.SessionPublicDir(st.SessionID), prof)
	}
}

func (d *Daemon) HandleHookPre(ctx context.Context, ev ipc.HookPreEvent) error {
	_, err := d.HandleHookPreWithTokenStatus(ctx, ev)
	return err
}

func (d *Daemon) HandleHookPreWithTokenStatus(ctx context.Context, ev ipc.HookPreEvent) (bool, error) {
	if ev.TicketToolName != "" && ev.TicketArgsHash != "" {
		sessID := ev.Record.ConversationID
		if sessID == "" {
			sessID = ev.Record.SessionKey
		}
		if sessID != "" {
			d.approvalMgr.RegisterPreToolTicket(sessID, ev.TicketToolName, ev.TicketArgsHash, 5*time.Minute)
		}
		// Also register under workspace+harness and harness keys because stdio MCP servers
		// (Claude Code, Antigravity) are spawned once without per-conversation session IDs in env.
		cleanWS := paths.RealPathClean(ev.Record.WorkspacePath)
		if cleanWS == "" {
			cleanWS = paths.RealPathClean(ev.Record.Cwd)
		}
		if cleanWS != "" && ev.Record.Harness != "" {
			d.approvalMgr.RegisterPreToolTicket("ws:"+ev.Record.Harness+":"+cleanWS, ev.TicketToolName, ev.TicketArgsHash, 5*time.Minute)
		}
		if ev.Record.Harness != "" {
			d.approvalMgr.RegisterPreToolTicket("h:"+ev.Record.Harness, ev.TicketToolName, ev.TicketArgsHash, 5*time.Minute)
		}
	}
	rawToolCallID := ev.Record.ToolCallID
	allowExecTok := ev.Record.Status == "running" && ev.Record.HookDecision == "allow"
	tok := strings.TrimSpace(ev.ExecToken)
	if tok == "" {
		tok = strings.TrimSpace(ev.Record.ExecToken)
	}
	if allowExecTok && tok != "" {
		ev.Record.ExecToken = tok
	} else {
		tok = ""
		ev.ExecToken = ""
		ev.Record.ExecToken = ""
	}
	effectiveTCID, err := d.store.InsertToolCallPreResolved(ctx, ev.Record)
	if err != nil {
		return false, err
	}
	ev.Record.ToolCallID = effectiveTCID

	tokenRegistered := false
	if allowExecTok && tok != "" {
		d.dropExecTicketsByToolCall(ev.Record.SessionKey, rawToolCallID)
		d.storeExecTicket(tok, execTicket{
			SessionKey:    ev.Record.SessionKey,
			Harness:       ev.Record.Harness,
			SessionID:     ev.Record.ConversationID,
			ToolCallID:    effectiveTCID,
			WorkspacePath: ev.Record.WorkspacePath,
			Cwd:           ev.Record.Cwd,
		})
		tokenRegistered = true
	} else if !allowExecTok {
		d.dropExecTicketsByToolCall(ev.Record.SessionKey, rawToolCallID)
	}
	if ev.Record.Status == "running" {
		d.correlator.Start(
			effectiveTCID,
			ev.Record.SessionKey,
			ev.Record.ConversationID,
			ev.Record.Harness,
			ev.Record.WorkspacePath,
			ev.Record.Cwd,
			ev.Record.ToolName,
		)
	}
	if d.convSyncer != nil {
		if ev.ArtifactDir != "" {
			d.convSyncer.ObserveArtifactDir(ev.Record.ConversationID, ev.ArtifactDir)
		}
		if ev.LSAddress != "" || ev.Record.ConversationID != "" {
			d.convSyncer.ObserveEndpoint(ev.Record.ConversationID, ev.LSAddress, ev.CSRFToken)
		}
	}
	return tokenRegistered, nil
}

func (d *Daemon) HandleHookPost(ctx context.Context, ev ipc.HookPostEvent) error {
	d.correlator.EndForSession(ev.SessionKey, ev.ToolCallID)
	d.dropExecTicketsByToolCall(ev.SessionKey, ev.ToolCallID)
	if ev.SessionKey != "" && ev.SessionTitle != "" {
		_ = d.store.UpdateExistingSessionByKey(ctx, ev.SessionKey, ev.SessionTitle, "", "", "")
	}
	var endedAt time.Time
	if ev.EndedAt != "" {
		if t, err := time.Parse(time.RFC3339Nano, ev.EndedAt); err == nil {
			endedAt = t
		}
	}
	return d.store.FinalizeToolCallPostForSession(ctx, ev.ToolCallID, ev.SessionKey, endedAt, ev.ErrorText)
}

func (d *Daemon) RequestGenericApproval(ctx context.Context, p ipc.GenericPromptPayload) (bool, string, *trust.Rule, error) {
	sessionKey := p.SessionKey
	if sessionKey == "" {
		h := p.Harness
		if h == "" {
			h = "codex"
		}
		if p.SessionID != "" {
			sessionKey = fmt.Sprintf("%s:conv:%s", h, p.SessionID)
		} else {
			sessionKey = h + ":default"
		}
	}
	dispName := d.store.GetSessionDisplayName(ctx, sessionKey, p.SessionID)
	approved, act, customRule, _ := d.approvalMgr.RequestGenericApprovalWithRule(ctx, approval.PromptRequest{
		Kind:               p.Kind,
		Harness:            p.Harness,
		SessionKey:         sessionKey,
		SessionDisplayName: dispName,
		ConversationID:     p.SessionID,
		WorkspacePath:      paths.RealPathClean(p.WorkspacePath),
		ToolName:           p.ToolName,
		Method:             p.Method,
		Methods:            p.Methods,
		Host:               p.Host,
		Hosts:              p.Hosts,
		Port:               p.Port,
		Path:               p.Path,
		Summary:            p.Summary,
		Rationale:          p.Rationale,
		GitContext:         p.GitContext,
	})
	return approved, string(act), customRule, nil
}

func (d *Daemon) ExecuteHostCommand(ctx context.Context, req ipc.ExecuteHostCommandRequest) (ipc.ExecuteHostCommandResponse, error) {
	if len(req.Argv) == 0 || strings.TrimSpace(req.Argv[0]) == "" {
		return ipc.ExecuteHostCommandResponse{}, errors.New("argv must be non-empty")
	}
	baseBin := strings.ToLower(filepath.Base(req.Argv[0]))
	switch baseBin {
	case "sh", "bash", "zsh", "fish", "dash", "ksh", "csh", "tcsh", "eval", "env", "su", "sudo":
		return ipc.ExecuteHostCommandResponse{}, fmt.Errorf("shell/privilege wrapper %q is rejected by request_host_command", baseBin)
	}
	for i := 0; i+1 < len(req.Argv); i++ {
		if (strings.HasPrefix(baseBin, "python") || baseBin == "node" || baseBin == "ruby" || baseBin == "perl") &&
			(req.Argv[i] == "-c" || req.Argv[i] == "-e") {
			return ipc.ExecuteHostCommandResponse{}, fmt.Errorf("inline eval flag %q on %s is rejected by request_host_command", req.Argv[i], baseBin)
		}
	}

	ws := paths.RealPathClean(req.WorkspacePath)
	cwd := paths.RealPathClean(req.Cwd)
	if cwd == "" {
		cwd = ws
	}
	if locked, src := d.trustEng.IsLockedDown(ws); locked {
		return ipc.ExecuteHostCommandResponse{}, fmt.Errorf("request_host_command blocked by %s", src)
	}
	if baseBin == "git" {
		if subcmd := extractGitSubcommand(req.Argv[1:]); isProxiedGitSubcommand(subcmd) && workspaceHasSSHBinding(d.trustEng.GetProjectProfile(ws)) {
			return ipc.ExecuteHostCommandResponse{}, fmt.Errorf("git %s is rejected by request_host_command when an SSH credential binding is active; run git %s directly inside the sandbox without overriding SSH_AUTH_SOCK or GIT_SSH_COMMAND", subcmd, subcmd)
		}
	}

	var grantID string
	if matched, ok := d.trustEng.MatchAndConsumeHostCommand(ws, req.Argv); ok {
		grantID = matched.ID
	} else {
		if req.TicketHash != "" {
			ticketOK := d.approvalMgr.ConsumePreToolTicket(req.SessionID, "request_host_command", req.TicketHash)
			if !ticketOK && req.Harness != "" && ws != "" {
				ticketOK = d.approvalMgr.ConsumePreToolTicket("ws:"+req.Harness+":"+ws, "request_host_command", req.TicketHash)
			}
			if !ticketOK && req.Harness != "" {
				ticketOK = d.approvalMgr.ConsumePreToolTicket("h:"+req.Harness, "request_host_command", req.TicketHash)
			}
			if !ticketOK {
				return ipc.ExecuteHostCommandResponse{}, errors.New("missing or expired PreToolUse human approval ticket for request_host_command")
			}
		} else if req.RequirePrompt {
			gitCtx := CollectGitContextSummary(cwd)
			approved, act, _, err := d.RequestGenericApproval(ctx, ipc.GenericPromptPayload{
				Kind:          approval.KindToolRequest,
				Harness:       req.Harness,
				SessionID:     req.SessionID,
				WorkspacePath: ws,
				ToolName:      "request_host_command",
				Summary:       strings.Join(req.Argv, " "),
				Rationale:     req.Rationale,
				GitContext:    gitCtx,
			})
			if err != nil {
				return ipc.ExecuteHostCommandResponse{}, err
			}
			if !approved {
				return ipc.ExecuteHostCommandResponse{}, errors.New("request_host_command denied by operator")
			}
			if act == string(approval.ActionAllowProject) {
				if g, err := d.trustEng.AddHostCommandGrant(ws, req.Argv, cwd, "workspace", req.Rationale); err == nil {
					grantID = g.ID
				}
			} else {
				if g, err := d.trustEng.AddHostCommandGrant(ws, req.Argv, cwd, "once", req.Rationale); err == nil {
					grantID = g.ID
					_, _ = d.trustEng.MatchAndConsumeHostCommand(ws, req.Argv)
				}
			}
		} else {
			return ipc.ExecuteHostCommandResponse{}, errors.New("unapproved request_host_command")
		}

		if grantID == "" {
			// Ticket-based fallback: record a consumed `once` grant
			if g, err := d.trustEng.AddHostCommandGrant(ws, req.Argv, cwd, "once", req.Rationale); err == nil {
				grantID = g.ID
				_, _ = d.trustEng.MatchAndConsumeHostCommand(ws, req.Argv)
			}
		}
	}

	sessionKey := fmt.Sprintf("%s:conv:%s", nonEmpty(req.Harness, "agy"), nonEmpty(req.SessionID, "default"))
	tcID := fmt.Sprintf("hcmd-%d", time.Now().UTC().UnixNano())
	if grantID != "" {
		d.trustEng.SetGrantProvenance(ws, grantID, tcID, sessionKey)
	}
	_ = d.store.InsertToolCallPre(ctx, store.ToolCallRecord{
		ToolCallID:     tcID,
		SessionKey:     sessionKey,
		Harness:        nonEmpty(req.Harness, "agy"),
		ConversationID: req.SessionID,
		WorkspacePath:  ws,
		Cwd:            cwd,
		ToolName:       "request_host_command",
		HostExec:       true,
		TargetSummary:  strings.Join(req.Argv, " "),
		HookDecision:   "allow",
		HookReason:     req.Rationale,
	})

	cmd := exec.CommandContext(ctx, req.Argv[0], req.Argv[1:]...)
	if cwd != "" {
		cmd.Dir = cwd
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()
	exitCode := 0
	var errTxt string
	if runErr != nil {
		errTxt = runErr.Error()
		if ee, ok := runErr.(*exec.ExitError); ok {
			exitCode = ee.ExitCode()
		} else {
			exitCode = 1
		}
	}
	_ = d.store.FinalizeToolCallPostForSession(ctx, tcID, sessionKey, time.Now().UTC(), errTxt)

	return ipc.ExecuteHostCommandResponse{
		ExitCode: exitCode,
		Stdout:   stdout.String(),
		Stderr:   stderr.String(),
		GrantID:  grantID,
	}, nil
}

// CollectGitContextSummary returns a compact `git status --short` + `git diff --stat` summary if dir is inside a Git repo.
func CollectGitContextSummary(dir string) string {
	if dir == "" {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()

	stOut, err := exec.CommandContext(ctx, "git", "-C", dir, "status", "--short", "--branch").Output()
	if err != nil {
		return ""
	}
	diffOut, _ := exec.CommandContext(ctx, "git", "-C", dir, "diff", "--stat").Output()
	var b strings.Builder
	b.WriteString(strings.TrimSpace(string(stOut)))
	if d := strings.TrimSpace(string(diffOut)); d != "" {
		b.WriteString("\n")
		b.WriteString(d)
	}
	s := b.String()
	if len(s) > 1024 {
		s = s[:1024] + "..."
	}
	return s
}

func (d *Daemon) ApproveProposal(ctx context.Context, proposalID string, approve bool) error {
	prop, err := d.store.GetRuleProposal(ctx, proposalID)
	if err != nil {
		return err
	}
	if prop == nil {
		return fmt.Errorf("proposal %q not found", proposalID)
	}

	if prop.ProposalKind == "remove" {
		targetID := strings.TrimSpace(prop.TargetRuleID)
		if targetID == "" {
			if parsed, pErr := trust.ParseSingleRuleYAML([]byte(prop.RuleYAML)); pErr == nil {
				targetID = parsed.ID
			}
		}
		if approve {
			if _, rErr := d.trustEng.RemoveRule(targetID); rErr != nil && !errors.Is(rErr, trust.ErrRuleNotFound) {
				return fmt.Errorf("remove rule %q: %w", targetID, rErr)
			}
			return d.store.UpdateRuleProposalStatus(ctx, proposalID, "approved")
		}
		if prop.Status == "approved" && strings.TrimSpace(prop.RuleYAML) != "" {
			rule, pErr := trust.ParseSingleRuleYAML([]byte(prop.RuleYAML))
			if pErr != nil {
				return fmt.Errorf("parse rule snapshot to restore: %w", pErr)
			}
			if _, aErr := d.trustEng.AddPersistentRule(rule); aErr != nil {
				return fmt.Errorf("restore removed rule: %w", aErr)
			}
		}
		return d.store.UpdateRuleProposalStatus(ctx, proposalID, "dismissed")
	}

	if approve {
		rule, err := trust.ParseSingleRuleYAML([]byte(prop.RuleYAML))
		if err != nil {
			return fmt.Errorf("invalid proposed rule: %w", err)
		}
		if prop.WorkspacePath != "" && (rule.Scope.Type == "" || rule.Scope.Type == trust.ScopeWorkspace) {
			rule.Scope.Type = trust.ScopeWorkspace
			rule.Scope.Workspace = prop.WorkspacePath
		}
		if _, err := d.trustEng.AddPersistentRule(rule); err != nil {
			return fmt.Errorf("persist approved rule: %w", err)
		}
		return d.store.UpdateRuleProposalStatus(ctx, proposalID, "approved")
	}

	if prop.Status == "approved" {
		if rule, pErr := trust.ParseSingleRuleYAML([]byte(prop.RuleYAML)); pErr == nil && rule.ID != "" {
			if _, rErr := d.trustEng.RemoveRule(rule.ID); rErr != nil && !errors.Is(rErr, trust.ErrRuleNotFound) {
				return fmt.Errorf("remove undone rule %q: %w", rule.ID, rErr)
			}
		}
	}
	return d.store.UpdateRuleProposalStatus(ctx, proposalID, "dismissed")
}

func (d *Daemon) TriggerConversationSync(ctx context.Context, force bool) {
	if d.convSyncer != nil {
		if force {
			d.convSyncer.ForceSyncNow(ctx)
		} else {
			d.convSyncer.SyncNow(ctx)
		}
	}
}

func nonEmpty(v, def string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return def
}

// projectSafeGitCommitEnv projects non-secret Git author, global excludesFile, & SSH public signing-key
// metadata into `cagey exec` via GIT_CONFIG_GLOBAL so signed `git commit` and `git status` work cleanly
// inside Seatbelt without ever mounting ~/.ssh, ~/.config/git, or global ~/.gitconfig.
func projectSafeGitCommitEnv(userHome, ws, pubDir string, base map[string]string) map[string]string {
	if ws == "" || pubDir == "" {
		return base
	}
	if userHome == "" {
		userHome, _ = os.UserHomeDir()
	}
	var pairs [][2]string
	for _, k := range []string{"user.name", "user.email", "gpg.format", "commit.gpgsign", "tag.gpgsign"} {
		out, err := exec.Command("git", "-C", ws, "config", "--get", k).Output()
		if err == nil {
			if val := strings.TrimSpace(string(out)); val != "" {
				pairs = append(pairs, [2]string{k, val})
			}
		}
	}

	if out, err := exec.Command("git", "-C", ws, "config", "--get", "user.signingkey").Output(); err == nil {
		spec := strings.TrimSpace(string(out))
		if spec != "" {
			if strings.HasPrefix(spec, "key::") {
				pairs = append(pairs, [2]string{"user.signingkey", spec})
			} else if isOpenSSHPubKeyLine(spec) {
				pairs = append(pairs, [2]string{"user.signingkey", "key::" + spec})
			} else {
				candidate := paths.RealPathClean(expandLeadingTilde(spec, userHome))
				if !strings.HasSuffix(candidate, ".pub") {
					candidate = candidate + ".pub"
				}
				if raw, rErr := os.ReadFile(candidate); rErr == nil {
					line := strings.TrimSpace(string(raw))
					if isOpenSSHPubKeyLine(line) {
						dst := filepath.Join(pubDir, "git-signing-key.pub")
						if paths.WritePublicFile(dst, []byte(line+"\n")) == nil {
							pairs = append(pairs, [2]string{"user.signingkey", dst})
						}
					}
				}
			}
		}
	}

	excludesTarget := "/dev/null"
	if srcExcludes := resolveGlobalGitExcludesPath(userHome, ws); srcExcludes != "" && isSafeGitExcludesSource(userHome, srcExcludes) {
		if fi, err := os.Stat(srcExcludes); err == nil && !fi.IsDir() && fi.Size() <= 256*1024 {
			if raw, rErr := os.ReadFile(srcExcludes); rErr == nil {
				dst := filepath.Join(pubDir, "gitignore_global")
				if paths.WritePublicFile(dst, raw) == nil {
					excludesTarget = dst
				}
			}
		}
	}
	pairs = append(pairs, [2]string{"core.excludesFile", excludesTarget})

	if base == nil {
		base = make(map[string]string, 4)
	}
	// Write a sanitized session gitconfig and point GIT_CONFIG_GLOBAL to it so Git never
	// hits EPERM calling open(~/.gitconfig) or access(~/.config/git/ignore) inside Seatbelt!
	var cfgBuf strings.Builder
	for _, kv := range pairs {
		sec, key, ok := strings.Cut(kv[0], ".")
		if !ok {
			continue
		}
		fmt.Fprintf(&cfgBuf, "[%s]\n\t%s = %s\n", sec, key, kv[1])
	}
	gitCfgPath := filepath.Join(pubDir, "gitconfig")
	if paths.WritePublicFile(gitCfgPath, []byte(cfgBuf.String())) == nil {
		base["GIT_CONFIG_GLOBAL"] = gitCfgPath
	}
	return base
}

func resolveGlobalGitExcludesPath(userHome, ws string) string {
	if out, err := exec.Command("git", "-C", ws, "config", "--get", "core.excludesfile").Output(); err == nil {
		if val := strings.TrimSpace(string(out)); val != "" {
			return paths.RealPathClean(expandLeadingTilde(val, userHome))
		}
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		p := paths.RealPathClean(filepath.Join(xdg, "git", "ignore"))
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	if userHome != "" {
		p := paths.RealPathClean(filepath.Join(userHome, ".config", "git", "ignore"))
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

func isSafeGitExcludesSource(userHome, candidate string) bool {
	if candidate == "" {
		return false
	}
	cleanHome := paths.RealPathClean(userHome)
	if cleanHome == "" {
		return true
	}
	for _, forbidden := range []string{".ssh", ".gnupg", ".aws", ".kube", "Library/Keychains"} {
		prefix := filepath.Join(cleanHome, forbidden)
		if candidate == prefix || strings.HasPrefix(candidate, prefix+string(filepath.Separator)) {
			return false
		}
	}
	return true
}

func expandLeadingTilde(p, userHome string) string {
	if userHome != "" && strings.HasPrefix(p, "~/") {
		return filepath.Join(userHome, strings.TrimPrefix(p, "~/"))
	}
	return p
}

func isOpenSSHPubKeyLine(s string) bool {
	if strings.Contains(s, "PRIVATE KEY") {
		return false
	}
	fields := strings.Fields(s)
	if len(fields) < 2 {
		return false
	}
	t := fields[0]
	return strings.HasPrefix(t, "ssh-") || strings.HasPrefix(t, "sk-") || strings.HasPrefix(t, "ecdsa-")
}

func extractGitSubcommand(args []string) string {
	for i := 0; i < len(args); i++ {
		a := strings.TrimSpace(args[i])
		if a == "" {
			continue
		}
		if a == "--" {
			return ""
		}
		// Global git flags that consume a separate following argument.
		switch a {
		case "-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--super-prefix", "--config-env":
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		return strings.ToLower(a)
	}
	return ""
}

func isProxiedGitSubcommand(subcmd string) bool {
	switch subcmd {
	case "commit", "tag", "push", "fetch", "pull", "clone":
		return true
	default:
		return false
	}
}

func workspaceHasSSHBinding(prof trust.ProjectProfile) bool {
	for _, b := range prof.CredentialBindings {
		if strings.EqualFold(strings.TrimSpace(b.Provider), "ssh") {
			return true
		}
	}
	return false
}
