package ipc

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/bgeesaman/cagey/internal/approval"
	"github.com/bgeesaman/cagey/internal/harness"
	"github.com/bgeesaman/cagey/internal/paths"
	"github.com/bgeesaman/cagey/internal/store"
	"github.com/bgeesaman/cagey/internal/trust"
)

const maxDarwinSunPath = 100

// BindUnixSocket binds a 0600 Unix domain socket at sockPath, transparently creating a 0700
// short symlink directory in /tmp if sockPath exceeds macOS's 104-byte sun_path limit.
func BindUnixSocket(sockPath string) (net.Listener, func(), error) {
	bindPath, cleanupLink, err := prepareUnixPath(sockPath, true)
	if err != nil {
		return nil, nil, err
	}
	_ = os.Remove(bindPath)
	_ = os.Remove(sockPath)

	ln, err := net.Listen("unix", bindPath)
	if err != nil {
		if cleanupLink != nil {
			cleanupLink()
		}
		return nil, nil, fmt.Errorf("listen unix %s: %w", sockPath, err)
	}
	if err := os.Chmod(bindPath, 0o600); err != nil {
		_ = ln.Close()
		if cleanupLink != nil {
			cleanupLink()
		}
		return nil, nil, fmt.Errorf("chmod 0600 %s: %w", sockPath, err)
	}

	cleanup := func() {
		_ = ln.Close()
		_ = os.Remove(bindPath)
		_ = os.Remove(sockPath)
		if cleanupLink != nil {
			cleanupLink()
		}
	}
	return ln, cleanup, nil
}

// DialUnixSocket connects to a 0600 Unix domain socket at sockPath and verifies LOCAL_PEERCRED UID.
func DialUnixSocket(ctx context.Context, sockPath string) (net.Conn, error) {
	dialPath, cleanupLink, err := prepareUnixPath(sockPath, false)
	if err != nil {
		return nil, err
	}
	if cleanupLink != nil {
		defer cleanupLink()
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", dialPath)
	if err != nil {
		return nil, err
	}
	if err := VerifyPeerUID(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func prepareUnixPath(sockPath string, create bool) (string, func(), error) {
	if len(sockPath) < maxDarwinSunPath {
		return sockPath, nil, nil
	}
	privDir := filepath.Dir(sockPath)
	base := filepath.Base(sockPath)
	sum := sha256.Sum256([]byte(privDir))
	shortDir := filepath.Join("/tmp", fmt.Sprintf("cagey-%d-%s", os.Getuid(), hex.EncodeToString(sum[:])[:10]))
	if err := os.MkdirAll(shortDir, 0o700); err != nil {
		return "", nil, fmt.Errorf("mkdir short socket dir %s: %w", shortDir, err)
	}
	_ = os.Chmod(shortDir, 0o700)
	linkDir := filepath.Join(shortDir, "p")
	if fi, err := os.Lstat(linkDir); err == nil {
		if fi.Mode()&os.ModeSymlink == 0 {
			return "", nil, fmt.Errorf("unexpected non-symlink at %s", linkDir)
		}
	} else if os.IsNotExist(err) {
		_ = os.Symlink(privDir, linkDir)
	}
	cleanup := func() {
		if create {
			_ = os.RemoveAll(shortDir)
		}
	}
	return filepath.Join(linkDir, base), cleanup, nil
}

func VerifyPeerUID(conn net.Conn) error {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return errors.New("not a unix socket connection")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return fmt.Errorf("syscall conn: %w", err)
	}
	var peerUID uint32
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		peerUID, sockErr = getSocketPeerUID(fd)
	}); err != nil {
		return fmt.Errorf("raw control: %w", err)
	}
	if sockErr != nil {
		return sockErr
	}
	expected := uint32(os.Getuid())
	if peerUID != expected {
		return fmt.Errorf("unauthorized peer uid %d (expected %d)", peerUID, expected)
	}
	return nil
}

// PrepareExecRequest asks `cagey daemon` to compile/refresh `sandbox.sb` and mint synthetic creds for `cagey exec`.
type PrepareExecRequest struct {
	ExecToken           string `json:"execToken,omitempty"`
	SessionID           string `json:"sessionId"`
	Harness             string `json:"harness"`
	ToolCallID          string `json:"toolCallId,omitempty"`
	WorkspacePath       string `json:"workspacePath"`
	Cwd                 string `json:"cwd,omitempty"`
	DetectedControlPort int    `json:"detectedControlPort,omitempty"`
	LSAddress           string `json:"lsAddress,omitempty"`
	CSRFToken           string `json:"csrfToken,omitempty"`
}

// PrepareExecResponse returns all paths & synthetic environment variables needed by `cagey exec`.
type PrepareExecResponse struct {
	SessionID          string            `json:"sessionId"`
	Harness            string            `json:"harness,omitempty"`
	ToolCallID         string            `json:"toolCallId,omitempty"`
	WorkspacePath      string            `json:"workspacePath"`
	Cwd                string            `json:"cwd,omitempty"`
	SandboxProfilePath string            `json:"sandboxProfilePath"`
	SessionTmpDir      string            `json:"sessionTmpDir"`
	SessionPublicDir   string            `json:"sessionPublicDir"`
	ProxyAddress       string            `json:"proxyAddress"`
	CABundlePath       string            `json:"caBundlePath"`
	SSHAgentSockPath   string            `json:"sshAgentSockPath"`
	HasLocalhostGrant  bool              `json:"hasLocalhostGrant"`
	ProxyToken         string            `json:"proxyToken,omitempty"`
	SyntheticEnv       map[string]string `json:"syntheticEnv,omitempty"`
}

type HookPreEvent struct {
	Record            store.ToolCallRecord `json:"record"`
	ExecToken         string               `json:"execToken,omitempty"`
	LSAddress         string               `json:"lsAddress,omitempty"`
	CSRFToken         string               `json:"csrfToken,omitempty"`
	ArtifactDir       string               `json:"artifactDir,omitempty"`
	RegisterTicketKey string               `json:"registerTicketKey,omitempty"`
	TicketToolName    string               `json:"ticketToolName,omitempty"`
	TicketArgsHash    string               `json:"ticketArgsHash,omitempty"`
}

type HookPostEvent struct {
	ToolCallID   string `json:"toolCallId"`
	SessionKey   string `json:"sessionKey,omitempty"`
	SessionTitle string `json:"sessionTitle,omitempty"`
	EndedAt      string `json:"endedAt"`
	ErrorText    string `json:"errorText,omitempty"`
}

// GenericPromptPayload requests a synchronous UI/CLI prompt from `cagey hook` or `cagey mcp`.
type GenericPromptPayload struct {
	Kind          approval.PromptKind `json:"kind"`
	Harness       string              `json:"harness"`
	SessionID     string              `json:"sessionId"`
	SessionKey    string              `json:"sessionKey"`
	WorkspacePath string              `json:"workspacePath"`
	ToolName      string              `json:"toolName,omitempty"`
	Method        string              `json:"method,omitempty"`
	Methods       []string            `json:"methods,omitempty"`
	Host          string              `json:"host,omitempty"`
	Hosts         []string            `json:"hosts,omitempty"`
	Port          int                 `json:"port,omitempty"`
	Path          string              `json:"path,omitempty"`
	Summary       string              `json:"summary"`
	Rationale     string              `json:"rationale,omitempty"`
	GitContext    string              `json:"gitContext,omitempty"`
}

// ExecuteHostCommandRequest executes an approved `request_host_command` outside Seatbelt.
type ExecuteHostCommandRequest struct {
	SessionID     string   `json:"sessionId"`
	Harness       string   `json:"harness"`
	WorkspacePath string   `json:"workspacePath"`
	Cwd           string   `json:"cwd"`
	Argv          []string `json:"argv"`
	Rationale     string   `json:"rationale"`
	TicketHash    string   `json:"ticketHash,omitempty"`
	RequirePrompt bool     `json:"requirePrompt,omitempty"`
}

type ExecuteHostCommandResponse struct {
	ExitCode int    `json:"exitCode"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
	GrantID  string `json:"grantId,omitempty"`
}

type HardwareTapEvent struct {
	TapID         string `json:"tapId"`
	Kind          string `json:"kind"` // "git-sign" | "ssh-auth"
	SessionKey    string `json:"sessionKey"`
	WorkspacePath string `json:"workspacePath,omitempty"`
	RepoName      string `json:"repoName,omitempty"`
	RemoteHost    string `json:"remoteHost,omitempty"`
	KeyLabel      string `json:"keyLabel,omitempty"`
	Message       string `json:"message"`
}

type DaemonController interface {
	ActiveListeners() []string
	BypassDefaultMinutes() int
	HarnessCoverage() []harness.HarnessCoverage
	ProtectHarness(harnessName string) error
	SetHarnessIgnored(harnessName string, ignored bool) error
	ReloadConfigIgnoredHarnesses()
	TrustEngine() *trust.Engine
	ApprovalManager() *approval.Manager
	Store() *store.Store
	PrepareExec(ctx context.Context, req PrepareExecRequest) (PrepareExecResponse, error)
	HandleHookPre(ctx context.Context, ev HookPreEvent) error
	HandleHookPost(ctx context.Context, ev HookPostEvent) error
	RequestGenericApproval(ctx context.Context, p GenericPromptPayload) (bool, string, *trust.Rule, error)
	ExecuteHostCommand(ctx context.Context, req ExecuteHostCommandRequest) (ExecuteHostCommandResponse, error)
	ApproveProposal(ctx context.Context, proposalID string, approve bool) error
	TriggerConversationSync(ctx context.Context, force bool)
}

// HookPreTokenController is implemented by *daemon.Daemon so hook_pre_tool explicitly reports
// whether a per-call execToken was accepted and persisted (distinguishing new daemons from v0.2.0).
type HookPreTokenController interface {
	HandleHookPreWithTokenStatus(ctx context.Context, ev HookPreEvent) (bool, error)
}

type AdminRequest struct {
	Type              string                     `json:"type"`
	Mode              string                     `json:"mode,omitempty"`
	Harness           string                     `json:"harness,omitempty"`
	Ignored           bool                       `json:"ignored,omitempty"`
	RequestID         string                     `json:"requestId,omitempty"`
	WorkspacePath     string                     `json:"workspacePath,omitempty"`
	SessionID         string                     `json:"sessionId,omitempty"`
	GrantID           string                     `json:"grantId,omitempty"`
	Lifetime          string                     `json:"lifetime,omitempty"`
	ToolName          string                     `json:"toolName,omitempty"`
	ArgsHash          string                     `json:"argsHash,omitempty"`
	Resolution        *approval.Resolution       `json:"resolution,omitempty"`
	Rule              *trust.Rule                `json:"rule,omitempty"`
	Mount             *trust.MountGrant          `json:"mount,omitempty"`
	Localhost         *trust.LocalhostGrant      `json:"localhost,omitempty"`
	DotenvGrant       *trust.DotenvFileGrant     `json:"dotenvGrant,omitempty"`
	MCPGrant          *trust.MCPToolGrant        `json:"mcpGrant,omitempty"`
	SSHGrant          *trust.SSHHostGrant        `json:"sshGrant,omitempty"`
	CredBinding       *trust.CredentialBinding   `json:"credBinding,omitempty"`
	PrepareExec       *PrepareExecRequest        `json:"prepareExec,omitempty"`
	HookPre           *HookPreEvent              `json:"hookPre,omitempty"`
	HookPost          *HookPostEvent             `json:"hookPost,omitempty"`
	GenericPrompt     *GenericPromptPayload      `json:"genericPrompt,omitempty"`
	HostCommand       *ExecuteHostCommandRequest `json:"hostCommand,omitempty"`
	ProposalID        string                     `json:"proposalId,omitempty"`
	Approve           bool                       `json:"approve,omitempty"`
	Proposal          *store.RuleProposal        `json:"proposal,omitempty"`
	Force             bool                       `json:"force,omitempty"`
}

type AdminResponse struct {
	OK   bool   `json:"ok"`
	Err  string `json:"error,omitempty"`
	Data any    `json:"data,omitempty"`
}

type StatusSnapshot struct {
	Running               bool                       `json:"running"`
	PID                   int                        `json:"pid"`
	GlobalMode            trust.GlobalMode           `json:"globalMode"`
	GlobalBypassExpiresAt string                     `json:"globalBypassExpiresAt,omitempty"`
	DefaultProjectMode    trust.ProjectMode          `json:"defaultProjectMode"`
	BypassDefaultMinutes  int                        `json:"bypassDefaultMinutes"`
	ActiveListeners       []string                   `json:"activeListeners"`
	Harnesses             []harness.HarnessCoverage  `json:"harnesses,omitempty"`
	PersistentRuleCount   int                        `json:"persistentRuleCount"`
	EphemeralRuleCount    int                        `json:"ephemeralRuleCount"`
	ProjectCount          int                        `json:"projectCount"`
	PendingApprovals      []approval.PendingSnapshot `json:"pendingApprovals"`
	PendingProposalCount  int                        `json:"pendingProposalCount"`
	RecentBlockedCount    int                        `json:"recentBlockedCount"`
}

type UIMessage struct {
	Type            string                   `json:"type"`
	Mode            string                   `json:"mode,omitempty"`
	BypassMinutes   int                      `json:"bypassMinutes,omitempty"`
	Harness         string                   `json:"harness,omitempty"`
	Ignored         bool                     `json:"ignored,omitempty"`
	RequestID       string                   `json:"requestId,omitempty"`
	Action          string                   `json:"action,omitempty"`
	Rule            *trust.Rule              `json:"rule,omitempty"`
	ProposalID      string                   `json:"proposalId,omitempty"`
	Approve         bool                     `json:"approve,omitempty"`
	SessionKey      string                   `json:"sessionKey,omitempty"`
	ConversationID  string                   `json:"conversationId,omitempty"`
	CustomLabel     string                   `json:"customLabel,omitempty"`
	RuleID          string                   `json:"ruleId,omitempty"`
	WorkspacePath   string                   `json:"workspacePath,omitempty"`
	GrantID         string                   `json:"grantId,omitempty"`
	Lifetime        string                   `json:"lifetime,omitempty"`
	CredBinding     *trust.CredentialBinding `json:"credBinding,omitempty"`
	DotenvGrant     *trust.DotenvFileGrant   `json:"dotenvGrant,omitempty"`
}

type Server struct {
	adminPath string
	uiPath    string
	ctrl      DaemonController

	adminLn      net.Listener
	adminCleanup func()
	uiLn         net.Listener
	uiCleanup    func()

	uiMu       sync.Mutex
	uiClients  map[*uiConn]struct{}
	activeTaps map[string]HardwareTapEvent
	closedCh   chan struct{}
}

type uiConn struct {
	conn net.Conn
	mu   sync.Mutex
}

func (c *uiConn) send(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	c.mu.Lock()
	defer c.mu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_, err = c.conn.Write(b)
	return err
}

func NewServer(adminPath, uiPath string, ctrl DaemonController) *Server {
	return &Server{
		adminPath:  adminPath,
		uiPath:     uiPath,
		ctrl:       ctrl,
		uiClients:  make(map[*uiConn]struct{}),
		activeTaps: make(map[string]HardwareTapEvent),
		closedCh:   make(chan struct{}),
	}
}

func (s *Server) Start() error {
	adminLn, adminCleanup, err := BindUnixSocket(s.adminPath)
	if err != nil {
		return fmt.Errorf("bind admin.sock: %w", err)
	}
	uiLn, uiCleanup, err := BindUnixSocket(s.uiPath)
	if err != nil {
		adminCleanup()
		return fmt.Errorf("bind ui.sock: %w", err)
	}
	s.adminLn = adminLn
	s.adminCleanup = adminCleanup
	s.uiLn = uiLn
	s.uiCleanup = uiCleanup

	go s.acceptAdminLoop()
	go s.acceptUILoop()
	return nil
}

func (s *Server) Close() error {
	select {
	case <-s.closedCh:
		return nil
	default:
		close(s.closedCh)
	}
	s.uiMu.Lock()
	for c := range s.uiClients {
		_ = c.conn.Close()
	}
	s.uiClients = make(map[*uiConn]struct{})
	s.uiMu.Unlock()

	if s.adminCleanup != nil {
		s.adminCleanup()
	}
	if s.uiCleanup != nil {
		s.uiCleanup()
	}
	return nil
}

func (s *Server) HasUIClients() bool {
	s.uiMu.Lock()
	defer s.uiMu.Unlock()
	return len(s.uiClients) > 0
}

func (s *Server) BroadcastStateSnapshot() {
	s.broadcastUI(s.buildUIStateSnapshot())
}

func (s *Server) BroadcastApprovalRequested(p approval.PendingSnapshot) {
	s.broadcastUI(map[string]any{
		"type":            "approval_requested",
		"pendingApproval": p,
		"requestId":       p.RequestID,
		"kind":            p.Kind,
		"expiresAt":       p.ExpiresAt,
		"remainingSeconds": p.RemainingSeconds,
		"harness":         p.Harness,
		"sessionKey":      p.SessionKey,
		"sessionDisplayName": p.SessionDisplayName,
		"conversationId":  p.ConversationID,
		"workspacePath":   p.WorkspacePath,
		"pid":             p.PID,
		"binary":          p.Binary,
		"argv":            p.Argv,
		"scheme":          p.Scheme,
		"method":          p.Method,
		"host":            p.Host,
		"port":            p.Port,
		"path":            p.Path,
		"toolName":        p.ToolName,
		"summary":         p.Summary,
		"rationale":       p.Rationale,
		"gitContext":      p.GitContext,
		"redactedHeaders": p.RedactedHeaders,
	})
}

func (s *Server) BroadcastApprovalDismissed(requestID, resolvedBy string) {
	s.broadcastUI(map[string]any{
		"type":       "approval_dismissed",
		"requestId":  requestID,
		"resolvedBy": resolvedBy,
	})
}

func (s *Server) BroadcastHardwareTapPending(ev HardwareTapEvent) {
	s.uiMu.Lock()
	s.activeTaps[ev.TapID] = ev
	s.uiMu.Unlock()
	s.broadcastUI(map[string]any{
		"type":  "hardware_tap_pending",
		"event": ev,
	})
}

func (s *Server) BroadcastHardwareTapCompleted(tapID string, allowed bool) {
	s.uiMu.Lock()
	delete(s.activeTaps, tapID)
	s.uiMu.Unlock()
	s.broadcastUI(map[string]any{
		"type":    "hardware_tap_completed",
		"tapId":   tapID,
		"allowed": allowed,
	})
}

func (s *Server) BroadcastSecurityAlert(alert store.SecurityAlertRecord) {
	s.broadcastUI(map[string]any{
		"type":  "security_alert",
		"alert": alert,
	})
	s.BroadcastStateSnapshot()
}

func (s *Server) BroadcastProposalsUpdated(pendingCount int) {
	s.broadcastUI(map[string]any{
		"type":         "proposals_updated",
		"pendingCount": pendingCount,
	})
}

func (s *Server) broadcastUI(msg any) {
	s.uiMu.Lock()
	clients := make([]*uiConn, 0, len(s.uiClients))
	for c := range s.uiClients {
		clients = append(clients, c)
	}
	s.uiMu.Unlock()

	for _, c := range clients {
		if err := c.send(msg); err != nil {
			_ = c.conn.Close()
			s.uiMu.Lock()
			delete(s.uiClients, c)
			s.uiMu.Unlock()
		}
	}
}

func (s *Server) buildStatusSnapshot() StatusSnapshot {
	gMode, exp := s.ctrl.TrustEngine().CurrentGlobalMode()
	var expStr string
	if exp != nil {
		expStr = exp.UTC().Format(time.RFC3339Nano)
	}
	defProj := s.ctrl.TrustEngine().DefaultProjectMode()
	pers, eph := s.ctrl.TrustEngine().ListRules()
	projs := s.ctrl.TrustEngine().ListProjects()
	pending := s.ctrl.ApprovalManager().ListPending()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	propCnt := s.ctrl.Store().CountPendingProposals(ctx)
	blockedCnt := s.ctrl.Store().CountRecentBlocked(ctx, time.Now().Add(-1*time.Hour))

	harnesses := s.ctrl.HarnessCoverage()
	if harnesses == nil {
		harnesses = []harness.HarnessCoverage{}
	}
	return StatusSnapshot{
		Running:               true,
		PID:                   os.Getpid(),
		GlobalMode:            gMode,
		GlobalBypassExpiresAt: expStr,
		DefaultProjectMode:    defProj,
		BypassDefaultMinutes:  s.ctrl.BypassDefaultMinutes(),
		ActiveListeners:       s.ctrl.ActiveListeners(),
		Harnesses:             harnesses,
		PersistentRuleCount:   len(pers),
		EphemeralRuleCount:    len(eph),
		ProjectCount:          len(projs),
		PendingApprovals:      pending,
		PendingProposalCount:  propCnt,
		RecentBlockedCount:    blockedCnt,
	}
}

func (s *Server) buildUIStateSnapshot() map[string]any {
	st := s.buildStatusSnapshot()
	active := s.ctrl.ApprovalManager().ActivePending()
	pers, eph := s.ctrl.TrustEngine().ListRules()
	projs := s.ctrl.TrustEngine().ListProjects()
	if pers == nil {
		pers = []trust.Rule{}
	}
	if eph == nil {
		eph = []trust.Rule{}
	}
	if projs == nil {
		projs = []trust.ProjectProfile{}
	}
	s.uiMu.Lock()
	taps := make([]HardwareTapEvent, 0, len(s.activeTaps))
	for _, t := range s.activeTaps {
		taps = append(taps, t)
	}
	s.uiMu.Unlock()

	return map[string]any{
		"type":                  "state_snapshot",
		"globalMode":            st.GlobalMode,
		"globalBypassExpiresAt": st.GlobalBypassExpiresAt,
		"defaultProjectMode":    st.DefaultProjectMode,
		"bypassDefaultMinutes":  st.BypassDefaultMinutes,
		"activeListeners":       st.ActiveListeners,
		"harnesses":             st.Harnesses,
		"pendingApproval":       active,
		"pendingProposalCount":  st.PendingProposalCount,
		"recentBlockedCount":    st.RecentBlockedCount,
		"persistentRules":       pers,
		"ephemeralRules":        eph,
		"projects":              projs,
		"activeTaps":            taps,
	}
}

func (s *Server) acceptAdminLoop() {
	for {
		conn, err := s.adminLn.Accept()
		if err != nil {
			select {
			case <-s.closedCh:
				return
			default:
				continue
			}
		}
		go s.handleAdminConn(conn)
	}
}

func (s *Server) handleAdminConn(conn net.Conn) {
	defer conn.Close()
	if err := VerifyPeerUID(conn); err != nil {
		return
	}
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	enc := json.NewEncoder(conn)

	for scanner.Scan() {
		var req AdminRequest
		if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
			_ = enc.Encode(AdminResponse{OK: false, Err: "invalid json: " + err.Error()})
			continue
		}
		isBlockingPrompt := req.Type == "request_generic_approval" || req.Type == "execute_host_command"
		resp := s.dispatchAdminWithConn(conn, req, isBlockingPrompt)
		if err := enc.Encode(resp); err != nil {
			return
		}
		if isBlockingPrompt {
			// CallAdmin uses 1 connection per RPC; return cleanly after completing a blocking prompt RPC.
			return
		}
	}
}

func (s *Server) dispatchAdmin(req AdminRequest) AdminResponse {
	return s.dispatchAdminWithConn(nil, req, false)
}

func (s *Server) dispatchAdminWithConn(conn net.Conn, req AdminRequest, cancelOnDisconnect bool) AdminResponse {
	// Long timeout for synchronous approval RPCs; fast timeout for regular admin calls
	timeout := 5 * time.Second
	switch req.Type {
	case "request_generic_approval":
		timeout = 230 * time.Second
	case "execute_host_command":
		timeout = 300 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	if cancelOnDisconnect && conn != nil {
		doneCh := make(chan struct{})
		watchDone := make(chan struct{})
		go func() {
			defer close(watchDone)
			var one [1]byte
			_, err := conn.Read(one[:])
			select {
			case <-doneCh:
				return
			default:
				if err != nil {
					cancel()
				}
			}
		}()
		defer func() {
			close(doneCh)
			_ = conn.SetReadDeadline(time.Now())
			<-watchDone
			_ = conn.SetReadDeadline(time.Time{})
		}()
	}

	switch req.Type {
	case "status":
		return AdminResponse{OK: true, Data: s.buildStatusSnapshot()}

	case "prepare_exec":
		if req.PrepareExec == nil {
			return AdminResponse{OK: false, Err: "missing prepareExec payload"}
		}
		out, err := s.ctrl.PrepareExec(ctx, *req.PrepareExec)
		if err != nil {
			return AdminResponse{OK: false, Err: err.Error()}
		}
		return AdminResponse{OK: true, Data: out}

	case "get_mode":
		gMode, gExp := s.ctrl.TrustEngine().CurrentGlobalMode()
		var gExpStr string
		if gExp != nil {
			gExpStr = gExp.UTC().Format(time.RFC3339Nano)
		}
		out := map[string]any{
			"globalMode":            gMode,
			"globalBypassExpiresAt": gExpStr,
			"defaultProjectMode":    s.ctrl.TrustEngine().DefaultProjectMode(),
			"bypassDefaultMinutes":  s.ctrl.BypassDefaultMinutes(),
		}
		if ws := strings.TrimSpace(req.WorkspacePath); ws != "" {
			cleanWS := paths.RealPathClean(ws)
			cfgPM, projEffPM, pExp := s.ctrl.TrustEngine().ProjectModeStatus(cleanWS)
			fullEff, src, fullExp := s.ctrl.TrustEngine().EffectiveMode(cleanWS)
			var pExpStr, fullExpStr string
			if pExp != nil {
				pExpStr = pExp.UTC().Format(time.RFC3339Nano)
			}
			if fullExp != nil {
				fullExpStr = fullExp.UTC().Format(time.RFC3339Nano)
			}
			out["workspacePath"] = cleanWS
			out["configuredProjectMode"] = cfgPM
			out["projectMode"] = projEffPM
			out["projectBypassExpiresAt"] = pExpStr
			out["effectiveMode"] = fullEff
			out["decisionSource"] = src
			out["effectiveBypassExpiresAt"] = fullExpStr
		}
		return AdminResponse{OK: true, Data: out}

	case "set_mode":
		ws := strings.TrimSpace(req.WorkspacePath)
		if ws == "" {
			gm, err := trust.ParseGlobalMode(req.Mode)
			if err != nil {
				return AdminResponse{OK: false, Err: err.Error()}
			}
			if gm == trust.GlobalModeBypass {
				return AdminResponse{
					OK:  false,
					Err: "security violation: bypass mode can only be activated from the native macOS GUI (ui.sock), never via admin.sock or CLI",
				}
			}
			if err := s.ctrl.TrustEngine().SetGlobalMode(gm); err != nil {
				return AdminResponse{OK: false, Err: err.Error()}
			}
			if gm == trust.GlobalModeLockdown {
				s.ctrl.ApprovalManager().DenyPendingForLockdown("")
			}
			s.BroadcastStateSnapshot()
			return AdminResponse{OK: true, Data: map[string]any{"globalMode": gm}}
		}

		pm, err := trust.ParseProjectMode(req.Mode)
		if err != nil {
			return AdminResponse{OK: false, Err: err.Error()}
		}
		if pm == trust.ProjectModeBypass {
			return AdminResponse{
				OK:  false,
				Err: "security violation: bypass mode can only be activated from the native macOS GUI (ui.sock), never via admin.sock or CLI",
			}
		}
		prof, err := s.ctrl.TrustEngine().SetProjectMode(ws, pm)
		if err != nil {
			return AdminResponse{OK: false, Err: err.Error()}
		}
		if pm == trust.ProjectModeLockdown {
			s.ctrl.ApprovalManager().DenyPendingForLockdown(prof.WorkspacePath)
		}
		s.BroadcastStateSnapshot()
		return AdminResponse{OK: true, Data: map[string]any{
			"workspacePath":         prof.WorkspacePath,
			"configuredProjectMode": prof.Mode,
			"projectMode":           prof.EffectiveMode,
		}}

	case "list_pending":
		return AdminResponse{OK: true, Data: s.ctrl.ApprovalManager().ListPending()}

	case "resolve_approval":
		if req.Resolution == nil {
			return AdminResponse{OK: false, Err: "missing resolution"}
		}
		if err := s.ctrl.ApprovalManager().Resolve(req.RequestID, *req.Resolution, "cli"); err != nil {
			return AdminResponse{OK: false, Err: err.Error()}
		}
		s.BroadcastStateSnapshot()
		return AdminResponse{OK: true}

	case "register_pretool_ticket":
		s.ctrl.ApprovalManager().RegisterPreToolTicket(req.SessionID, req.ToolName, req.ArgsHash, 5*time.Minute)
		return AdminResponse{OK: true}

	case "consume_pretool_ticket":
		ok := s.ctrl.ApprovalManager().ConsumePreToolTicket(req.SessionID, req.ToolName, req.ArgsHash)
		return AdminResponse{OK: true, Data: map[string]any{"valid": ok}}

	case "request_generic_approval":
		if req.GenericPrompt == nil {
			return AdminResponse{OK: false, Err: "missing genericPrompt"}
		}
		approved, action, customRule, err := s.ctrl.RequestGenericApproval(ctx, *req.GenericPrompt)
		if err != nil {
			return AdminResponse{OK: false, Err: err.Error()}
		}
		data := map[string]any{
			"approved": approved,
			"action":   action,
		}
		if customRule != nil {
			data["rule"] = customRule
		}
		return AdminResponse{OK: true, Data: data}

	case "execute_host_command":
		if req.HostCommand == nil {
			return AdminResponse{OK: false, Err: "missing hostCommand"}
		}
		res, err := s.ctrl.ExecuteHostCommand(ctx, *req.HostCommand)
		if err != nil {
			return AdminResponse{OK: false, Err: err.Error()}
		}
		return AdminResponse{OK: true, Data: res}

	case "get_project_trust":
		if strings.TrimSpace(req.WorkspacePath) == "" {
			return AdminResponse{OK: true, Data: s.ctrl.TrustEngine().ListProjects()}
		}
		return AdminResponse{OK: true, Data: s.ctrl.TrustEngine().GetProjectProfile(req.WorkspacePath)}

	case "grant_project_network":
		if req.Rule == nil {
			return AdminResponse{OK: false, Err: "missing rule"}
		}
		r, err := s.ctrl.TrustEngine().AddProjectNetworkRule(req.WorkspacePath, *req.Rule)
		if err != nil {
			return AdminResponse{OK: false, Err: err.Error()}
		}
		return AdminResponse{OK: true, Data: r}

	case "grant_ephemeral_network":
		if req.Rule == nil {
			return AdminResponse{OK: false, Err: "missing rule"}
		}
		r, err := s.ctrl.TrustEngine().AddEphemeralRule(*req.Rule)
		if err != nil {
			return AdminResponse{OK: false, Err: err.Error()}
		}
		return AdminResponse{OK: true, Data: r}

	case "grant_project_mount":
		if req.Mount == nil {
			return AdminResponse{OK: false, Err: "missing mount"}
		}
		g, err := s.ctrl.TrustEngine().AddProjectMount(req.WorkspacePath, req.Mount.Path, req.Mount.Mode, req.Mount.Rationale)
		if err != nil {
			return AdminResponse{OK: false, Err: err.Error()}
		}
		s.ctrl.TrustEngine().SetGrantProvenance(req.WorkspacePath, g.ID, req.Mount.SourceToolCallID, req.Mount.SourceSessionKey)
		return AdminResponse{OK: true, Data: g}

	case "grant_project_localhost":
		if req.Localhost == nil {
			return AdminResponse{OK: false, Err: "missing localhost"}
		}
		g, err := s.ctrl.TrustEngine().SetProjectLocalhost(req.WorkspacePath, req.Localhost.Mode, req.Localhost.Ports, req.Localhost.Rationale)
		if err != nil {
			return AdminResponse{OK: false, Err: err.Error()}
		}
		s.ctrl.TrustEngine().SetGrantProvenance(req.WorkspacePath, g.ID, req.Localhost.SourceToolCallID, req.Localhost.SourceSessionKey)
		return AdminResponse{OK: true, Data: g}

	case "grant_project_dotenv":
		if req.DotenvGrant == nil {
			return AdminResponse{OK: false, Err: "missing dotenvGrant"}
		}
		g, err := s.ctrl.TrustEngine().AddProjectDotenvDirect(req.WorkspacePath, req.DotenvGrant.RelPath, req.DotenvGrant.Mode, req.DotenvGrant.Rationale)
		if err != nil {
			return AdminResponse{OK: false, Err: err.Error()}
		}
		s.ctrl.TrustEngine().SetGrantProvenance(req.WorkspacePath, g.ID, req.DotenvGrant.SourceToolCallID, req.DotenvGrant.SourceSessionKey)
		return AdminResponse{OK: true, Data: g}

	case "grant_project_mcp":
		if req.MCPGrant == nil {
			return AdminResponse{OK: false, Err: "missing mcpGrant"}
		}
		g, err := s.ctrl.TrustEngine().AddProjectMCPTool(req.WorkspacePath, req.MCPGrant.Entry, req.MCPGrant.Rationale)
		if err != nil {
			return AdminResponse{OK: false, Err: err.Error()}
		}
		s.ctrl.TrustEngine().SetGrantProvenance(req.WorkspacePath, g.ID, req.MCPGrant.SourceToolCallID, req.MCPGrant.SourceSessionKey)
		return AdminResponse{OK: true, Data: g}

	case "grant_project_ssh":
		if req.SSHGrant == nil {
			return AdminResponse{OK: false, Err: "missing sshGrant"}
		}
		g, err := s.ctrl.TrustEngine().AddProjectSSHHost(req.WorkspacePath, req.SSHGrant.Host, req.SSHGrant.Port, req.SSHGrant.Rationale)
		if err != nil {
			return AdminResponse{OK: false, Err: err.Error()}
		}
		s.ctrl.TrustEngine().SetGrantProvenance(req.WorkspacePath, g.ID, req.SSHGrant.SourceToolCallID, req.SSHGrant.SourceSessionKey)
		return AdminResponse{OK: true, Data: g}

	case "grant_project_cred":
		if req.CredBinding == nil {
			return AdminResponse{OK: false, Err: "missing credBinding"}
		}
		g, err := s.ctrl.TrustEngine().AddProjectCredentialBinding(req.WorkspacePath, *req.CredBinding)
		if err != nil {
			return AdminResponse{OK: false, Err: err.Error()}
		}
		return AdminResponse{OK: true, Data: g}

	case "grant_ephemeral_cred":
		if req.CredBinding == nil {
			return AdminResponse{OK: false, Err: "missing credBinding"}
		}
		g, err := s.ctrl.TrustEngine().AddEphemeralCredentialBinding(req.WorkspacePath, *req.CredBinding)
		if err != nil {
			return AdminResponse{OK: false, Err: err.Error()}
		}
		return AdminResponse{OK: true, Data: g}

	case "grant_ephemeral_mcp":
		if req.MCPGrant == nil {
			return AdminResponse{OK: false, Err: "missing mcpGrant"}
		}
		g, err := s.ctrl.TrustEngine().AddEphemeralMCPTool(req.WorkspacePath, req.MCPGrant.Entry, req.MCPGrant.Rationale)
		if err != nil {
			return AdminResponse{OK: false, Err: err.Error()}
		}
		s.ctrl.TrustEngine().SetGrantProvenance(req.WorkspacePath, g.ID, req.MCPGrant.SourceToolCallID, req.MCPGrant.SourceSessionKey)
		return AdminResponse{OK: true, Data: g}

	case "grant_ephemeral_mount":
		if req.Mount == nil {
			return AdminResponse{OK: false, Err: "missing mount"}
		}
		g, err := s.ctrl.TrustEngine().AddEphemeralMount(req.WorkspacePath, req.Mount.Path, req.Mount.Mode, req.Mount.Rationale)
		if err != nil {
			return AdminResponse{OK: false, Err: err.Error()}
		}
		s.ctrl.TrustEngine().SetGrantProvenance(req.WorkspacePath, g.ID, req.Mount.SourceToolCallID, req.Mount.SourceSessionKey)
		return AdminResponse{OK: true, Data: g}

	case "grant_ephemeral_localhost":
		if req.Localhost == nil {
			return AdminResponse{OK: false, Err: "missing localhost"}
		}
		g, err := s.ctrl.TrustEngine().SetEphemeralLocalhost(req.WorkspacePath, req.Localhost.Mode, req.Localhost.Ports, req.Localhost.Rationale)
		if err != nil {
			return AdminResponse{OK: false, Err: err.Error()}
		}
		s.ctrl.TrustEngine().SetGrantProvenance(req.WorkspacePath, g.ID, req.Localhost.SourceToolCallID, req.Localhost.SourceSessionKey)
		return AdminResponse{OK: true, Data: g}

	case "set_host_cmd_lifetime":
		g, err := s.ctrl.TrustEngine().SetHostCommandLifetime(req.WorkspacePath, req.GrantID, req.Lifetime)
		if err != nil {
			return AdminResponse{OK: false, Err: err.Error()}
		}
		return AdminResponse{OK: true, Data: g}

	case "revoke_project_grant":
		cat, err := s.ctrl.TrustEngine().RevokeProjectGrant(req.WorkspacePath, req.GrantID)
		if err != nil {
			return AdminResponse{OK: false, Err: err.Error()}
		}
		return AdminResponse{OK: true, Data: map[string]any{"category": cat, "grantId": req.GrantID}}

	case "reset_project_trust":
		if err := s.ctrl.TrustEngine().ResetProject(req.WorkspacePath); err != nil {
			return AdminResponse{OK: false, Err: err.Error()}
		}
		return AdminResponse{OK: true}

	case "list_rules":
		pers, eph := s.ctrl.TrustEngine().ListRules()
		return AdminResponse{OK: true, Data: map[string]any{
			"persistent": pers,
			"ephemeral":  eph,
		}}

	case "add_rule":
		if req.Rule == nil {
			return AdminResponse{OK: false, Err: "missing rule"}
		}
		added, err := s.ctrl.TrustEngine().AddPersistentRule(*req.Rule)
		if err != nil {
			return AdminResponse{OK: false, Err: err.Error()}
		}
		return AdminResponse{OK: true, Data: added}

	case "remove_rule":
		ruleID := strings.TrimSpace(req.RequestID)
		if req.Rule != nil && ruleID == "" {
			ruleID = strings.TrimSpace(req.Rule.ID)
		}
		removed, err := s.ctrl.TrustEngine().RemoveRule(ruleID)
		if err != nil {
			return AdminResponse{OK: false, Err: err.Error()}
		}
		return AdminResponse{OK: true, Data: removed}

	case "reload_rules":
		if err := s.ctrl.TrustEngine().ReloadAll(); err != nil {
			return AdminResponse{OK: false, Err: err.Error()}
		}
		return AdminResponse{OK: true}

	case "hook_pre_tool":
		if req.HookPre == nil {
			return AdminResponse{OK: false, Err: "missing hookPre"}
		}
		if tc, ok := s.ctrl.(HookPreTokenController); ok {
			registered, err := tc.HandleHookPreWithTokenStatus(ctx, *req.HookPre)
			if err != nil {
				return AdminResponse{OK: false, Err: err.Error()}
			}
			return AdminResponse{OK: true, Data: map[string]any{"execTokenRegistered": registered}}
		}
		if err := s.ctrl.HandleHookPre(ctx, *req.HookPre); err != nil {
			return AdminResponse{OK: false, Err: err.Error()}
		}
		return AdminResponse{OK: true}

	case "hook_post_tool":
		if req.HookPost == nil {
			return AdminResponse{OK: false, Err: "missing hookPost"}
		}
		if err := s.ctrl.HandleHookPost(ctx, *req.HookPost); err != nil {
			return AdminResponse{OK: false, Err: err.Error()}
		}
		return AdminResponse{OK: true}

	case "propose_rule":
		if req.Proposal == nil {
			return AdminResponse{OK: false, Err: "missing proposal"}
		}
		prop := *req.Proposal
		if prop.ProposalKind == "" {
			prop.ProposalKind = "add"
		}
		if prop.ProposalKind == "remove" {
			targetID := strings.TrimSpace(prop.TargetRuleID)
			if targetID == "" {
				return AdminResponse{OK: false, Err: "targetRuleId is required for remove proposals"}
			}
			existingRule, ok := s.ctrl.TrustEngine().GetPersistentRule(targetID)
			if !ok {
				return AdminResponse{OK: false, Err: fmt.Sprintf("persistent rule %q not found", targetID)}
			}
			if existingPending, err := s.ctrl.Store().FindPendingRemovalProposal(ctx, targetID); err == nil && existingPending != nil {
				return AdminResponse{OK: true, Data: map[string]any{
					"proposal_id": existingPending.ID,
					"status":      "already_queued_for_human_approval",
				}}
			}
			if strings.TrimSpace(prop.RuleYAML) == "" {
				if y, err := trust.MarshalSingleRuleYAML(existingRule); err == nil {
					prop.RuleYAML = y
				}
			}
		} else {
			if _, err := trust.ParseSingleRuleYAML([]byte(prop.RuleYAML)); err != nil {
				return AdminResponse{OK: false, Err: err.Error()}
			}
		}
		if err := s.ctrl.Store().InsertRuleProposal(ctx, prop); err != nil {
			return AdminResponse{OK: false, Err: err.Error()}
		}
		cnt := s.ctrl.Store().CountPendingProposals(ctx)
		s.BroadcastProposalsUpdated(cnt)
		s.BroadcastStateSnapshot()
		return AdminResponse{OK: true, Data: map[string]any{
			"proposal_id": prop.ID,
			"status":      "queued_for_human_approval",
		}}

	case "review_proposal":
		if err := s.ctrl.ApproveProposal(ctx, req.ProposalID, req.Approve); err != nil {
			return AdminResponse{OK: false, Err: err.Error()}
		}
		cnt := s.ctrl.Store().CountPendingProposals(ctx)
		s.BroadcastProposalsUpdated(cnt)
		s.BroadcastStateSnapshot()
		return AdminResponse{OK: true}

	case "sync_conversations":
		s.ctrl.TriggerConversationSync(ctx, req.Force)
		return AdminResponse{OK: true}

	case "protect_harness":
		if err := s.ctrl.ProtectHarness(req.Harness); err != nil {
			return AdminResponse{OK: false, Err: err.Error()}
		}
		s.BroadcastStateSnapshot()
		return AdminResponse{OK: true, Data: map[string]any{"harness": req.Harness, "protected": true}}

	case "ignore_harness":
		if err := s.ctrl.SetHarnessIgnored(req.Harness, req.Ignored); err != nil {
			return AdminResponse{OK: false, Err: err.Error()}
		}
		s.BroadcastStateSnapshot()
		return AdminResponse{OK: true, Data: map[string]any{"harness": req.Harness, "ignored": req.Ignored}}

	case "refresh_coverage":
		s.ctrl.ReloadConfigIgnoredHarnesses()
		s.BroadcastStateSnapshot()
		return AdminResponse{OK: true}

	default:
		return AdminResponse{OK: false, Err: fmt.Sprintf("unknown admin command %q", req.Type)}
	}
}

func (s *Server) acceptUILoop() {
	for {
		conn, err := s.uiLn.Accept()
		if err != nil {
			select {
			case <-s.closedCh:
				return
			default:
				continue
			}
		}
		go s.handleUIConn(conn)
	}
}

func (s *Server) handleUIConn(conn net.Conn) {
	if err := VerifyPeerUID(conn); err != nil {
		_ = conn.Close()
		return
	}
	client := &uiConn{conn: conn}
	s.uiMu.Lock()
	s.uiClients[client] = struct{}{}
	s.uiMu.Unlock()

	defer func() {
		s.uiMu.Lock()
		delete(s.uiClients, client)
		s.uiMu.Unlock()
		_ = conn.Close()
	}()

	if err := client.send(s.buildUIStateSnapshot()); err != nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		s.ctrl.TriggerConversationSync(ctx, false)
	}()
	if active := s.ctrl.ApprovalManager().ActivePending(); active != nil {
		_ = client.send(map[string]any{
			"type":            "approval_requested",
			"pendingApproval": active,
			"requestId":       active.RequestID,
		})
	}

	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		var cmd UIMessage
		if err := json.Unmarshal(scanner.Bytes(), &cmd); err != nil {
			_ = client.send(map[string]any{"type": "error", "error": err.Error()})
			continue
		}
		s.dispatchUICommand(client, cmd)
	}
}

func (s *Server) dispatchUICommand(client *uiConn, cmd UIMessage) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	switch cmd.Type {
	case "resolve_approval":
		res := approval.Resolution{
			Action:     approval.ResolveAction(cmd.Action),
			CustomRule: cmd.Rule,
		}
		if err := s.ctrl.ApprovalManager().Resolve(cmd.RequestID, res, "ui"); err != nil {
			_ = client.send(map[string]any{"type": "error", "error": err.Error()})
			return
		}
		s.BroadcastStateSnapshot()

	case "set_mode", "set_global_mode":
		if cmd.Type == "set_mode" && strings.TrimSpace(cmd.WorkspacePath) != "" {
			s.handleUIProjectModeCommand(client, cmd)
			return
		}
		gm, err := trust.ParseGlobalMode(cmd.Mode)
		if err != nil {
			_ = client.send(map[string]any{"type": "error", "error": err.Error()})
			return
		}
		if gm == trust.GlobalModeBypass {
			mins := cmd.BypassMinutes
			if mins <= 0 {
				mins = s.ctrl.BypassDefaultMinutes()
			}
			mins = trust.ClampBypassMinutes(mins)
			s.ctrl.TrustEngine().SetGlobalBypass(time.Duration(mins) * time.Minute)
			s.BroadcastStateSnapshot()
			return
		}
		if err := s.ctrl.TrustEngine().SetGlobalMode(gm); err != nil {
			_ = client.send(map[string]any{"type": "error", "error": err.Error()})
			return
		}
		if gm == trust.GlobalModeLockdown {
			s.ctrl.ApprovalManager().DenyPendingForLockdown("")
		}
		s.BroadcastStateSnapshot()

	case "set_project_mode":
		s.handleUIProjectModeCommand(client, cmd)

	case "review_proposal":
		if err := s.ctrl.ApproveProposal(ctx, cmd.ProposalID, cmd.Approve); err != nil {
			_ = client.send(map[string]any{"type": "error", "error": err.Error()})
			return
		}
		cnt := s.ctrl.Store().CountPendingProposals(ctx)
		s.BroadcastProposalsUpdated(cnt)
		s.BroadcastStateSnapshot()

	case "add_rule":
		if cmd.Rule == nil {
			_ = client.send(map[string]any{"type": "error", "error": "missing rule"})
			return
		}
		r := *cmd.Rule
		if r.Action == "" {
			r.Action = trust.ActionAllow
		}
		switch r.Scope.Type {
		case trust.ScopeSession, trust.ScopeOnce:
			if strings.TrimSpace(r.Scope.SessionKey) == "" && strings.TrimSpace(cmd.SessionKey) != "" {
				r.Scope.SessionKey = strings.TrimSpace(cmd.SessionKey)
			}
			if strings.TrimSpace(r.Scope.Workspace) == "" && strings.TrimSpace(cmd.WorkspacePath) != "" {
				r.Scope.Workspace = strings.TrimSpace(cmd.WorkspacePath)
			}
			if _, err := s.ctrl.TrustEngine().AddEphemeralRule(r); err != nil {
				_ = client.send(map[string]any{"type": "error", "error": err.Error()})
				return
			}
		default:
			if r.Scope.Type == "" {
				if strings.TrimSpace(cmd.WorkspacePath) != "" {
					r.Scope.Type = trust.ScopeWorkspace
					r.Scope.Workspace = strings.TrimSpace(cmd.WorkspacePath)
				} else {
					r.Scope.Type = trust.ScopeGlobal
				}
			}
			if r.Scope.Type == trust.ScopeWorkspace && strings.TrimSpace(r.Scope.Workspace) == "" {
				r.Scope.Workspace = strings.TrimSpace(cmd.WorkspacePath)
			}
			if _, err := s.ctrl.TrustEngine().AddPersistentRule(r); err != nil {
				_ = client.send(map[string]any{"type": "error", "error": err.Error()})
				return
			}
		}
		s.BroadcastStateSnapshot()

	case "remove_rule":
		if _, err := s.ctrl.TrustEngine().RemoveRule(cmd.RuleID); err != nil {
			_ = client.send(map[string]any{"type": "error", "error": err.Error()})
			return
		}
		s.BroadcastStateSnapshot()

	case "revoke_project_grant":
		if _, err := s.ctrl.TrustEngine().RevokeProjectGrant(cmd.WorkspacePath, cmd.GrantID); err != nil {
			_ = client.send(map[string]any{"type": "error", "error": err.Error()})
			return
		}
		s.BroadcastStateSnapshot()

	case "set_host_cmd_lifetime":
		if _, err := s.ctrl.TrustEngine().SetHostCommandLifetime(cmd.WorkspacePath, cmd.GrantID, cmd.Lifetime); err != nil {
			_ = client.send(map[string]any{"type": "error", "error": err.Error()})
			return
		}
		s.BroadcastStateSnapshot()

	case "reset_project_trust":
		if err := s.ctrl.TrustEngine().ResetProject(cmd.WorkspacePath); err != nil {
			_ = client.send(map[string]any{"type": "error", "error": err.Error()})
			return
		}
		s.BroadcastStateSnapshot()

	case "bind_project_cred":
		if cmd.CredBinding != nil {
			if _, err := s.ctrl.TrustEngine().AddProjectCredentialBinding(cmd.WorkspacePath, *cmd.CredBinding); err != nil {
				_ = client.send(map[string]any{"type": "error", "error": err.Error()})
				return
			}
			s.BroadcastStateSnapshot()
		}

	case "set_dotenv_direct":
		if cmd.DotenvGrant != nil {
			if _, err := s.ctrl.TrustEngine().AddProjectDotenvDirect(cmd.WorkspacePath, cmd.DotenvGrant.RelPath, cmd.DotenvGrant.Mode, cmd.DotenvGrant.Rationale); err != nil {
				_ = client.send(map[string]any{"type": "error", "error": err.Error()})
				return
			}
			s.BroadcastStateSnapshot()
		}

	case "set_session_label":
		target := strings.TrimSpace(cmd.SessionKey)
		if target == "" {
			target = strings.TrimSpace(cmd.ConversationID)
		}
		if target != "" {
			_, _ = s.ctrl.Store().SetSessionCustomLabel(ctx, target, cmd.CustomLabel)
		}
		s.BroadcastStateSnapshot()

	case "protect_harness":
		if err := s.ctrl.ProtectHarness(cmd.Harness); err != nil {
			_ = client.send(map[string]any{"type": "error", "error": err.Error()})
			return
		}
		s.BroadcastStateSnapshot()

	case "ignore_harness":
		if err := s.ctrl.SetHarnessIgnored(cmd.Harness, cmd.Ignored); err != nil {
			_ = client.send(map[string]any{"type": "error", "error": err.Error()})
			return
		}
		s.BroadcastStateSnapshot()

	case "ping", "request_snapshot":
		_ = client.send(s.buildUIStateSnapshot())
	}
}

func (s *Server) handleUIProjectModeCommand(client *uiConn, cmd UIMessage) {
	ws := strings.TrimSpace(cmd.WorkspacePath)
	if ws == "" {
		_ = client.send(map[string]any{"type": "error", "error": "workspacePath is required for project mode"})
		return
	}
	rawMode := strings.ToLower(strings.TrimSpace(cmd.Mode))
	if rawMode == "end_bypass" || rawMode == "clear_bypass" {
		s.ctrl.TrustEngine().ClearProjectBypass(ws)
		s.BroadcastStateSnapshot()
		return
	}
	pm, err := trust.ParseProjectMode(rawMode)
	if err != nil {
		_ = client.send(map[string]any{"type": "error", "error": err.Error()})
		return
	}
	if pm == trust.ProjectModeBypass {
		mins := cmd.BypassMinutes
		if mins <= 0 {
			mins = s.ctrl.BypassDefaultMinutes()
		}
		mins = trust.ClampBypassMinutes(mins)
		if _, err := s.ctrl.TrustEngine().SetProjectBypass(ws, time.Duration(mins)*time.Minute); err != nil {
			_ = client.send(map[string]any{"type": "error", "error": err.Error()})
			return
		}
		s.BroadcastStateSnapshot()
		return
	}
	prof, err := s.ctrl.TrustEngine().SetProjectMode(ws, pm)
	if err != nil {
		_ = client.send(map[string]any{"type": "error", "error": err.Error()})
		return
	}
	if pm == trust.ProjectModeLockdown {
		s.ctrl.ApprovalManager().DenyPendingForLockdown(prof.WorkspacePath)
	}
	s.BroadcastStateSnapshot()
}

func CallAdmin(ctx context.Context, adminSockPath string, req AdminRequest) (AdminResponse, error) {
	conn, err := DialUnixSocket(ctx, adminSockPath)
	if err != nil {
		return AdminResponse{}, err
	}
	defer conn.Close()

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return AdminResponse{}, err
	}
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	if !scanner.Scan() {
		if err := scanner.Err(); err != nil {
			return AdminResponse{}, err
		}
		return AdminResponse{}, errors.New("empty response from cagey daemon")
	}
	var resp AdminResponse
	if err := json.Unmarshal(scanner.Bytes(), &resp); err != nil {
		return AdminResponse{}, err
	}
	return resp, nil
}
