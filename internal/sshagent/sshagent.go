package sshagent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bgeesaman/cagey/internal/approval"
	"github.com/bgeesaman/cagey/internal/ipc"
	"github.com/bgeesaman/cagey/internal/paths"
	"github.com/bgeesaman/cagey/internal/proxy"
	"github.com/bgeesaman/cagey/internal/store"
	"github.com/bgeesaman/cagey/internal/trust"
)

const (
	sshAgentFailure           byte = 5
	sshAgentSuccess           byte = 6
	sshAgentcRequestIdentites byte = 11
	sshAgentIdentitiesAnswer  byte = 12
	sshAgentcSignRequest      byte = 13
	sshAgentSignResponse      byte = 14

	maxAgentFrameLen = 256 * 1024
)

type HUDCallbacks struct {
	OnTapPending   func(ev ipc.HardwareTapEvent)
	OnTapCompleted func(tapID string, allowed bool)
	OnSecurityAlert func(al store.SecurityAlertRecord)
}

type Options struct {
	Layout       *paths.Layout
	Trust        *trust.Engine
	Approval     *approval.Manager
	Store        *store.Store
	HostAuthSock string // captured on daemon startup before any scrubbing
	HUD          HUDCallbacks
	// Optional custom dialer for SSH CONNECT upstream targets in isolated tests
	DialSSHUpstream func(ctx context.Context, addr string) (net.Conn, error)
}

type sessionSocket struct {
	sessionID     string
	sessionKey    string
	harness       string
	workspacePath string
	sockPath      string
	ln            net.Listener
	cleanup       func()
}

type activeSSHTunnel struct {
	SessionID string
	Host      string
	Port      int
	StartedAt time.Time
}

type Manager struct {
	layout       *paths.Layout
	trustEng     *trust.Engine
	approvalMgr  *approval.Manager
	store        *store.Store
	hostAuthSock string
	hud          HUDCallbacks
	dialSSH      func(ctx context.Context, addr string) (net.Conn, error)

	mu            sync.Mutex
	sockets       map[string]*sessionSocket    // sessionID -> listener
	activeTunnels map[string][]*activeSSHTunnel // sessionID -> live approved SSH tunnels
	tapSeq        atomic.Uint64
	closed        bool
}

func NewManager(opts Options) *Manager {
	hostSock := strings.TrimSpace(opts.HostAuthSock)
	if hostSock == "" {
		hostSock = strings.TrimSpace(os.Getenv("CAGEY_HOST_SSH_AUTH_SOCK"))
	}
	if hostSock == "" {
		hostSock = strings.TrimSpace(os.Getenv("SSH_AUTH_SOCK"))
	}
	dialFn := opts.DialSSHUpstream
	if dialFn == nil {
		dialFn = func(ctx context.Context, addr string) (net.Conn, error) {
			var d net.Dialer
			d.Timeout = 15 * time.Second
			return d.DialContext(ctx, "tcp", addr)
		}
	}
	return &Manager{
		layout:        opts.Layout,
		trustEng:      opts.Trust,
		approvalMgr:   opts.Approval,
		store:         opts.Store,
		hostAuthSock:  hostSock,
		hud:           opts.HUD,
		dialSSH:       dialFn,
		sockets:       make(map[string]*sessionSocket),
		activeTunnels: make(map[string][]*activeSSHTunnel),
	}
}

func (m *Manager) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	socks := make([]*sessionSocket, 0, len(m.sockets))
	for _, s := range m.sockets {
		socks = append(socks, s)
	}
	m.sockets = make(map[string]*sessionSocket)
	m.activeTunnels = make(map[string][]*activeSSHTunnel)
	m.mu.Unlock()

	for _, s := range socks {
		if s.cleanup != nil {
			s.cleanup()
		}
	}
	return nil
}

// EnsureSessionSocket binds (or reuses) `convs/<sessionID>/public/ssh-agent.sock` (0600).
func (m *Manager) EnsureSessionSocket(sessionID, sessionKey, harness, workspacePath string) (string, error) {
	if m.layout == nil {
		return "", errors.New("sshagent requires Layout")
	}
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		sessionID = "default"
	}
	ws := paths.RealPathClean(workspacePath)

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return "", errors.New("sshagent manager closed")
	}
	if existing, ok := m.sockets[sessionID]; ok {
		existing.workspacePath = ws
		if harness != "" {
			existing.harness = harness
		}
		if sessionKey != "" {
			existing.sessionKey = sessionKey
		}
		m.mu.Unlock()
		return existing.sockPath, nil
	}
	m.mu.Unlock()

	if _, _, _, err := m.layout.EnsureSessionDirs(sessionID); err != nil {
		return "", err
	}
	sockPath := m.layout.SessionSSHAgentSock(sessionID)
	ln, cleanup, err := ipc.BindUnixSocket(sockPath)
	if err != nil {
		return "", fmt.Errorf("bind session ssh-agent.sock: %w", err)
	}

	if harness == "" {
		harness = "agy"
	}
	if sessionKey == "" {
		sessionKey = fmt.Sprintf("%s:conv:%s", harness, sessionID)
	}

	ss := &sessionSocket{
		sessionID:     sessionID,
		sessionKey:    sessionKey,
		harness:       harness,
		workspacePath: ws,
		sockPath:      sockPath,
		ln:            ln,
		cleanup:       cleanup,
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		cleanup()
		return "", errors.New("sshagent manager closed")
	}
	if raceWinner, ok := m.sockets[sessionID]; ok {
		m.mu.Unlock()
		cleanup()
		return raceWinner.sockPath, nil
	}
	m.sockets[sessionID] = ss
	m.mu.Unlock()

	go m.acceptLoop(ss)
	return sockPath, nil
}

func (m *Manager) acceptLoop(ss *sessionSocket) {
	for {
		conn, err := ss.ln.Accept()
		if err != nil {
			return
		}
		go m.handleAgentClient(ss, conn)
	}
}

func (m *Manager) handleAgentClient(ss *sessionSocket, client net.Conn) {
	defer client.Close()
	if err := ipc.VerifyPeerUID(client); err != nil {
		return
	}

	for {
		msgType, payload, err := readAgentFrame(client)
		if err != nil {
			return
		}

		m.mu.Lock()
		ws := ss.workspacePath
		sk := ss.sessionKey
		harness := ss.harness
		sessID := ss.sessionID
		m.mu.Unlock()

		switch msgType {
		case sshAgentcRequestIdentites:
			respType, respPayload, rErr := m.handleRequestIdentities(ws)
			if rErr != nil {
				_ = writeAgentFrame(client, sshAgentFailure, nil)
				continue
			}
			_ = writeAgentFrame(client, respType, respPayload)

		case sshAgentcSignRequest:
			respType, respPayload := m.handleSignRequest(sessID, sk, harness, ws, payload)
			_ = writeAgentFrame(client, respType, respPayload)

		default:
			// Deterministically block ADD_IDENTITY, REMOVE_IDENTITY, REMOVE_ALL, LOCK, PKCS#11, etc.!
			if m.store != nil {
				_, _ = m.store.InsertSSHEvent(context.Background(), &store.SSHEventRecord{
					SessionKey:     sk,
					Harness:        harness,
					ConversationID: sessID,
					WorkspacePath:  ws,
					Kind:           "agent-denied",
					Decision:       "deny",
					Reason:         fmt.Sprintf("blocked_ssh_agent_op_%d", msgType),
				})
			}
			_ = writeAgentFrame(client, sshAgentFailure, nil)
		}
	}
}

type agentIdentity struct {
	KeyBlob     []byte
	Comment     string
	Fingerprint string
}

func (m *Manager) handleRequestIdentities(workspacePath string) (byte, []byte, error) {
	allowedSet := m.resolveAllowedProjectKeySet(workspacePath)
	if allowedSet.empty() || m.hostAuthSock == "" {
		// Return valid empty SSH_AGENT_IDENTITIES_ANSWER (nkeys = 0)
		var empty [4]byte
		return sshAgentIdentitiesAnswer, empty[:], nil
	}

	hostRespType, hostPayload, err := m.roundTripHostAgent(sshAgentcRequestIdentites, nil)
	if err != nil || hostRespType != sshAgentIdentitiesAnswer {
		var empty [4]byte
		return sshAgentIdentitiesAnswer, empty[:], nil
	}

	allKeys, err := parseIdentitiesAnswer(hostPayload)
	if err != nil {
		var empty [4]byte
		return sshAgentIdentitiesAnswer, empty[:], nil
	}

	var filtered []agentIdentity
	for _, k := range allKeys {
		if allowedSet.matches(k) {
			filtered = append(filtered, k)
		}
	}
	return sshAgentIdentitiesAnswer, encodeIdentitiesAnswer(filtered), nil
}

func (m *Manager) handleSignRequest(sessionID, sessionKey, harness, workspacePath string, payload []byte) (byte, []byte) {
	start := time.Now()
	keyBlob, dataToSign, _, err := parseSignRequest(payload)
	if err != nil {
		return sshAgentFailure, nil
	}
	fp := FingerprintSSHKeyBlob(keyBlob)

	allowedSet := m.resolveAllowedProjectKeySet(workspacePath)
	if !allowedSet.matches(agentIdentity{KeyBlob: keyBlob, Fingerprint: fp}) {
		if m.store != nil {
			_, _ = m.store.InsertSSHEvent(context.Background(), &store.SSHEventRecord{
				SessionKey:     sessionKey,
				Harness:        harness,
				ConversationID: sessionID,
				WorkspacePath:  workspacePath,
				Kind:           "agent-denied",
				KeyFingerprint: fp,
				Decision:       "deny",
				Reason:         "key_not_allowed_for_project",
			})
		}
		return sshAgentFailure, nil
	}

	isSSHSig, sigNamespace := ParseSSHSigData(dataToSign)
	repoName := filepath.Base(workspacePath)
	if repoName == "" || repoName == "." || repoName == "/" {
		repoName = "workspace"
	}

	var kind, remoteHost, hudMessage string
	if isSSHSig && sigNamespace == "git" {
		// Case A: Git Commit / Tag SSHSIG
		kind = "git-sign"
		hudMessage = fmt.Sprintf("Tap hardware token to sign Git commit in %s", repoName)
	} else if isSSHSig {
		// Non-git SSHSIG namespace rejected by default
		if m.store != nil {
			_, _ = m.store.InsertSSHEvent(context.Background(), &store.SSHEventRecord{
				SessionKey:     sessionKey,
				Harness:        harness,
				ConversationID: sessionID,
				WorkspacePath:  workspacePath,
				Kind:           "agent-denied",
				KeyFingerprint: fp,
				Namespace:      sigNamespace,
				Decision:       "deny",
				Reason:         "non_git_sshsig_namespace:" + sigNamespace,
			})
		}
		return sshAgentFailure, nil
	} else {
		// Case B: SSH Transport Auth Challenge — MUST match an active approved `cagey ssh-proxy` CONNECT tunnel!
		activeHost, ok := m.findActiveTunnelHost(sessionID)
		if !ok {
			if m.store != nil {
				_, _ = m.store.InsertSSHEvent(context.Background(), &store.SSHEventRecord{
					SessionKey:     sessionKey,
					Harness:        harness,
					ConversationID: sessionID,
					WorkspacePath:  workspacePath,
					Kind:           "ssh-auth",
					KeyFingerprint: fp,
					Decision:       "deny",
					Reason:         "tap_jack_blocked_no_active_ssh_tunnel",
				})
				al := store.SecurityAlertRecord{
					Severity:       "HIGH",
					Kind:           "ssh_tap_jack",
					SessionKey:     sessionKey,
					Harness:        harness,
					ConversationID: sessionID,
					WorkspacePath:  workspacePath,
					Summary:        fmt.Sprintf("Blocked unapproved SSH authentication signature request (%s) without an active cagey ssh-proxy tunnel", fp),
				}
				_, _ = m.store.InsertSecurityAlert(context.Background(), &al)
				if m.hud.OnSecurityAlert != nil {
					m.hud.OnSecurityAlert(al)
				}
			}
			return sshAgentFailure, nil
		}
		kind = "ssh-auth"
		remoteHost = activeHost
		hudMessage = fmt.Sprintf("Tap hardware token to authenticate SSH to %s", remoteHost)
	}

	if m.hostAuthSock == "" {
		return sshAgentFailure, nil
	}

	tapID := fmt.Sprintf("tap-%d", m.tapSeq.Add(1))
	if m.hud.OnTapPending != nil {
		m.hud.OnTapPending(ipc.HardwareTapEvent{
			TapID:         tapID,
			Kind:          kind,
			SessionKey:    sessionKey,
			WorkspacePath: workspacePath,
			RepoName:      repoName,
			RemoteHost:    remoteHost,
			KeyLabel:      fp,
			Message:       hudMessage,
		})
	}

	respType, respPayload, fwdErr := m.roundTripHostAgent(sshAgentcSignRequest, payload)
	allowed := fwdErr == nil && respType == sshAgentSignResponse
	if m.hud.OnTapCompleted != nil {
		m.hud.OnTapCompleted(tapID, allowed)
	}

	decision := "allow"
	reason := ""
	if !allowed {
		decision = "deny"
		if fwdErr != nil {
			reason = fwdErr.Error()
		} else {
			reason = "host_agent_rejected_or_timed_out"
		}
	}

	if m.store != nil {
		_, _ = m.store.InsertSSHEvent(context.Background(), &store.SSHEventRecord{
			SessionKey:     sessionKey,
			Harness:        harness,
			ConversationID: sessionID,
			WorkspacePath:  workspacePath,
			Kind:           kind,
			KeyFingerprint: fp,
			Namespace:      sigNamespace,
			RemoteHost:     remoteHost,
			Decision:       decision,
			Reason:         reason,
			DurationMs:     time.Since(start).Milliseconds(),
		})
	}

	if !allowed {
		return sshAgentFailure, nil
	}
	return respType, respPayload
}

// HandleSSHConnect handles `CONNECT <host>:<port>` carrying `X-Cagey-Proto: ssh` from `cagey ssh-proxy`.
func (m *Manager) HandleSSHConnect(
	clientConn net.Conn,
	clientReader *bufio.Reader,
	connectReq *http.Request,
	host string,
	port int,
	attr proxy.ConnAttribution,
) {
	start := time.Now()
	host = strings.ToLower(strings.TrimSpace(host))
	if port <= 0 {
		port = 22
	}
	sessionID := attr.ConversationID
	if sessionID == "" {
		sessionID = "default"
	}

	effMode, effSrc, _ := m.trustEng.EffectiveMode(attr.WorkspacePath)
	if effMode == trust.ProjectModeLockdown {
		m.recordSSHConnect(attr, host, port, "deny", effSrc, start)
		_, _ = io.WriteString(clientConn, "HTTP/1.1 403 Forbidden\r\nX-Blocked-By: cagey\r\nConnection: close\r\n\r\n")
		return
	}

	approved := effMode == trust.ProjectModeBypass || m.trustEng.HasProjectSSHHost(attr.WorkspacePath, host, port)
	if !approved && effMode == trust.ProjectModeLearning && m.approvalMgr != nil {
		dispName := ""
		if m.store != nil {
			dispName = m.store.GetSessionDisplayName(context.Background(), attr.SessionKey, sessionID)
		}
		ok, act, _ := m.approvalMgr.RequestGenericApproval(context.Background(), approval.PromptRequest{
			Kind:               approval.KindSSHConnect,
			Harness:            attr.Harness,
			SessionKey:         attr.SessionKey,
			SessionDisplayName: dispName,
			ConversationID:     sessionID,
			WorkspacePath:      attr.WorkspacePath,
			Host:               host,
			Port:               port,
			Summary:            fmt.Sprintf("ssh://%s:%d", host, port),
			Rationale:          "Outbound Git/SSH tunnel via cagey ssh-proxy",
		})
		if ok {
			approved = true
			if act == approval.ActionAllowProject && attr.WorkspacePath != "" {
				_, _ = m.trustEng.AddProjectSSHHost(attr.WorkspacePath, host, port, "approved SSH tunnel")
			}
		}
	}

	if !approved {
		m.recordSSHConnect(attr, host, port, "deny", "ssh_host_not_allowlisted", start)
		msg := fmt.Sprintf(`{"error":"ssh_blocked_by_cagey","host":%q,"port":%d,"hint":"Call request_credential_binding(provider=\"ssh\", profile=\"default\", hosts=[%q], rationale=\"...\") to allow SSH access for this project."}`, host, port, host)
		resp := fmt.Sprintf("HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(msg), msg)
		_, _ = io.WriteString(clientConn, resp)
		return
	}

	targetAddr := net.JoinHostPort(host, strconv.Itoa(port))
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	upConn, err := m.dialSSH(ctx, targetAddr)
	cancel()
	if err != nil {
		m.recordSSHConnect(attr, host, port, "deny", "dial_error:"+err.Error(), start)
		_, _ = io.WriteString(clientConn, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
		return
	}
	defer upConn.Close()

	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	// Register active SSH tunnel lease on sessionID for the duration of the splice!
	lease := m.registerActiveTunnel(sessionID, host, port)
	defer m.unregisterActiveTunnel(sessionID, lease)

	m.recordSSHConnect(attr, host, port, "allow", "project:ssh_host", start)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if clientReader != nil && clientReader.Buffered() > 0 {
			buf := make([]byte, clientReader.Buffered())
			n, _ := clientReader.Read(buf)
			if n > 0 {
				_, _ = upConn.Write(buf[:n])
			}
		}
		_, _ = io.Copy(upConn, clientConn)
		if tc, ok := upConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, upConn)
		if tc, ok := clientConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

func (m *Manager) recordSSHConnect(attr proxy.ConnAttribution, host string, port int, decision, reason string, start time.Time) {
	if m.store == nil {
		return
	}
	_, _ = m.store.InsertSSHEvent(context.Background(), &store.SSHEventRecord{
		SessionKey:     attr.SessionKey,
		ToolCallID:     attr.ToolCallID,
		Harness:        attr.Harness,
		ConversationID: attr.ConversationID,
		WorkspacePath:  attr.WorkspacePath,
		Kind:           "ssh-connect",
		RemoteHost:     host,
		RemotePort:     port,
		Decision:       decision,
		Reason:         reason,
		DurationMs:     time.Since(start).Milliseconds(),
	})
}

func (m *Manager) registerActiveTunnel(sessionID, host string, port int) *activeSSHTunnel {
	t := &activeSSHTunnel{
		SessionID: sessionID,
		Host:      host,
		Port:      port,
		StartedAt: time.Now().UTC(),
	}
	m.mu.Lock()
	m.activeTunnels[sessionID] = append(m.activeTunnels[sessionID], t)
	m.mu.Unlock()
	return t
}

func (m *Manager) unregisterActiveTunnel(sessionID string, target *activeSSHTunnel) {
	m.mu.Lock()
	defer m.mu.Unlock()
	list := m.activeTunnels[sessionID]
	for i, item := range list {
		if item == target {
			m.activeTunnels[sessionID] = append(list[:i], list[i+1:]...)
			break
		}
	}
}

func (m *Manager) findActiveTunnelHost(sessionID string) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	list := m.activeTunnels[sessionID]
	if len(list) == 0 {
		return "", false
	}
	last := list[len(list)-1]
	return fmt.Sprintf("%s:%d", last.Host, last.Port), true
}

func (m *Manager) roundTripHostAgent(msgType byte, payload []byte) (byte, []byte, error) {
	dialCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	conn, err := ipc.DialUnixSocket(dialCtx, m.hostAuthSock)
	cancel()
	if err != nil {
		return 0, nil, err
	}
	defer conn.Close()
	// Allow up to 60s for physical hardware YubiKey/TouchID tap!
	_ = conn.SetDeadline(time.Now().Add(60 * time.Second))
	if err := writeAgentFrame(conn, msgType, payload); err != nil {
		return 0, nil, err
	}
	return readAgentFrame(conn)
}

type allowedKeySet struct {
	allowAll     bool
	fingerprints map[string]struct{}
	comments     map[string]struct{}
}

func (s allowedKeySet) matches(id agentIdentity) bool {
	if s.allowAll {
		return true
	}
	if _, ok := s.fingerprints[id.Fingerprint]; ok {
		return true
	}
	if id.Comment != "" {
		if _, ok := s.comments[id.Comment]; ok {
			return true
		}
	}
	return false
}

func (m *Manager) resolveAllowedProjectKeySet(workspacePath string) mapKeySet {
	set := allowedKeySet{
		fingerprints: make(map[string]struct{}),
		comments:     make(map[string]struct{}),
	}

	// 1. Inspect repo/global `git config --get user.signingkey` on host
	if workspacePath != "" {
		if out, err := exec.Command("git", "-C", workspacePath, "config", "--get", "user.signingkey").Output(); err == nil {
			addPublicKeySpec(&set, strings.TrimSpace(string(out)))
		}
	}

	// 2. Inspect project trust `CredentialBindings` with `provider == "ssh"`
	if m.trustEng != nil && workspacePath != "" {
		prof := m.trustEng.GetProjectProfile(workspacePath)
		for _, b := range prof.CredentialBindings {
			if b.Provider == "ssh" {
				addPublicKeySpec(&set, b.Profile)
			}
		}
	}
	return mapKeySet{allowedKeySet: set}
}

type mapKeySet struct {
	allowedKeySet
}

func lenAllowed(s mapKeySet) int {
	if s.allowAll {
		return 1
	}
	return len(s.fingerprints) + len(s.comments)
}

func (m *Manager) resolveAllowedProjectKeySetLen(s mapKeySet) int {
	return lenAllowed(s)
}

// Allow checking len(allowedSet) via helper method:
func (s mapKeySet) empty() bool {
	return !s.allowAll && len(s.fingerprints) == 0 && len(s.comments) == 0
}

func addPublicKeySpec(set *allowedKeySet, spec string) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return
	}
	if spec == "default" || spec == "*" {
		// Wait: only "any-host-key" if explicitly bound as "default" AND git signingkey wasn't set?
		// Wait: §4.6.1 says: "filters returned keys to ONLY the project's configured git config user.signingkey
		// (or explicitly bound project SSH public key fingerprint)... Unrelated personal/infra keys in your host
		// ssh-agent are completely invisible inside the sandbox."
		// If profile=="default" on an SSH binding, let's check git global signingkey or ~/.ssh/*.pub only if specified;
		// if spec starts with "SHA256:", match exact fingerprint!
		if spec == "default" {
			if out, err := exec.Command("git", "config", "--global", "--get", "user.signingkey").Output(); err == nil {
				globalSpec := strings.TrimSpace(string(out))
				if globalSpec != "" && globalSpec != "default" {
					addPublicKeySpec(set, globalSpec)
				}
			}
			return
		}
	}
	spec = strings.TrimPrefix(spec, "key::")
	if strings.HasPrefix(spec, "SHA256:") {
		set.fingerprints[spec] = struct{}{}
		return
	}
	// Inline OpenSSH public key line ("ssh-ed25519 AAAAC3... [comment]" or "sk-ssh-ed25519@openssh.com ...")
	if fields := strings.Fields(spec); len(fields) >= 2 && (strings.HasPrefix(fields[0], "ssh-") || strings.HasPrefix(fields[0], "ecdsa-") || strings.HasPrefix(fields[0], "sk-")) {
		if blob, err := base64.StdEncoding.DecodeString(fields[1]); err == nil {
			set.fingerprints[FingerprintSSHKeyBlob(blob)] = struct{}{}
			return
		}
	}
	// File path to .pub (or private key path whose .pub sibling exists)
	expanded := paths.RealPathClean(spec)
	for _, candidate := range []string{expanded, expanded + ".pub"} {
		if data, err := os.ReadFile(candidate); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				fields := strings.Fields(strings.TrimSpace(line))
				if len(fields) >= 2 {
					if blob, err := base64.StdEncoding.DecodeString(fields[1]); err == nil {
						set.fingerprints[FingerprintSSHKeyBlob(blob)] = struct{}{}
						return
					}
				}
			}
		}
	}
	set.comments[spec] = struct{}{}
}

// FingerprintSSHKeyBlob computes OpenSSH's standard `"SHA256:<unpadded-base64>"` public key fingerprint.
func FingerprintSSHKeyBlob(blob []byte) string {
	sum := sha256.Sum256(blob)
	return "SHA256:" + strings.TrimRight(base64.StdEncoding.EncodeToString(sum[:]), "=")
}

// ParseSSHSigData parses OpenSSH PROTOCOL.sshsig `data_to_sign` (`"SSHSIG" || string(namespace) || ...`).
func ParseSSHSigData(data []byte) (isSSHSig bool, namespace string) {
	if len(data) < 10 || string(data[:6]) != "SSHSIG" {
		return false, ""
	}
	nsBytes, _, ok := readSSHString(data[6:])
	if !ok {
		return false, ""
	}
	return true, string(nsBytes)
}

func readAgentFrame(r io.Reader) (byte, []byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return 0, nil, err
	}
	frameLen := binary.BigEndian.Uint32(lenBuf[:])
	if frameLen == 0 || frameLen > maxAgentFrameLen {
		return 0, nil, fmt.Errorf("invalid ssh-agent frame length %d", frameLen)
	}
	buf := make([]byte, frameLen)
	if _, err := io.ReadFull(r, buf); err != nil {
		return 0, nil, err
	}
	return buf[0], buf[1:], nil
}

func writeAgentFrame(w io.Writer, msgType byte, payload []byte) error {
	frameLen := uint32(1 + len(payload))
	buf := make([]byte, 4+frameLen)
	binary.BigEndian.PutUint32(buf[:4], frameLen)
	buf[4] = msgType
	copy(buf[5:], payload)
	_, err := w.Write(buf)
	return err
}

func parseIdentitiesAnswer(payload []byte) ([]agentIdentity, error) {
	if len(payload) < 4 {
		return nil, errors.New("short identities payload")
	}
	nkeys := binary.BigEndian.Uint32(payload[:4])
	if nkeys > 1024 {
		return nil, errors.New("excessive identity count")
	}
	rest := payload[4:]
	out := make([]agentIdentity, 0, nkeys)
	for i := uint32(0); i < nkeys; i++ {
		blob, r1, ok := readSSHString(rest)
		if !ok {
			return nil, errors.New("truncated key blob")
		}
		comment, r2, ok := readSSHString(r1)
		if !ok {
			return nil, errors.New("truncated key comment")
		}
		rest = r2
		out = append(out, agentIdentity{
			KeyBlob:     blob,
			Comment:     string(comment),
			Fingerprint: FingerprintSSHKeyBlob(blob),
		})
	}
	return out, nil
}

func encodeIdentitiesAnswer(keys []agentIdentity) []byte {
	var b bytes.Buffer
	var nBuf [4]byte
	binary.BigEndian.PutUint32(nBuf[:], uint32(len(keys)))
	b.Write(nBuf[:])
	for _, k := range keys {
		writeSSHString(&b, k.KeyBlob)
		writeSSHString(&b, []byte(k.Comment))
	}
	return b.Bytes()
}

func parseSignRequest(payload []byte) (keyBlob []byte, data []byte, flags uint32, err error) {
	kb, r1, ok := readSSHString(payload)
	if !ok {
		return nil, nil, 0, errors.New("truncated sign key_blob")
	}
	dt, r2, ok := readSSHString(r1)
	if !ok {
		return nil, nil, 0, errors.New("truncated sign data")
	}
	if len(r2) >= 4 {
		flags = binary.BigEndian.Uint32(r2[:4])
	}
	return kb, dt, flags, nil
}

func readSSHString(b []byte) (val []byte, rest []byte, ok bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := binary.BigEndian.Uint32(b[:4])
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, false
	}
	return b[4 : 4+n], b[4+n:], true
}

func writeSSHString(b *bytes.Buffer, data []byte) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(data)))
	b.Write(lenBuf[:])
	b.Write(data)
}
