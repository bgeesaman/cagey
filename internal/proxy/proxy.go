package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bgeesaman/cagey/internal/approval"
	"github.com/bgeesaman/cagey/internal/ca"
	"github.com/bgeesaman/cagey/internal/paths"
	"github.com/bgeesaman/cagey/internal/procinfo"
	"github.com/bgeesaman/cagey/internal/redact"
	"github.com/bgeesaman/cagey/internal/store"
	"github.com/bgeesaman/cagey/internal/trust"
)

type ExfiltrationHit struct {
	BindingID  string
	Provider   string
	Marker     string
	TargetHost string
	Summary    string
}

// CredentialInterceptor allows Milestone 2's L7 Credential Proxy to check exfiltration tripwires
// on ALL requests and swap synthetic tokens / recompute AWS SigV4 on allowed upstream requests.
type CredentialInterceptor interface {
	CheckExfiltration(sessionID, workspacePath, host string, req *http.Request, bodyPrefix []byte) *ExfiltrationHit
	ApplyUpstreamCredentials(ctx context.Context, sessionID, workspacePath, host string, outReq *http.Request, fullBody []byte, bodyComplete bool) (bindingLabel string, newBody []byte, err error)
}

// ProxyTokenBinding holds authoritative session and workspace attribution bound to a daemon-minted proxy token.
type ProxyTokenBinding struct {
	SessionKey    string
	SessionID     string
	Harness       string
	WorkspacePath string
}

// ConnAttribution holds resolved session, workspace, harness, and OS process attribution for a proxy connection.
type ConnAttribution struct {
	Harness        string
	SessionKey     string
	ConversationID string
	WorkspacePath  string
	ToolCallID     string
	TokenBound     bool
	Proc           *procinfo.ClientProcessInfo
}

type SSHConnectFunc func(clientConn net.Conn, clientReader *bufio.Reader, connectReq *http.Request, host string, port int, attr ConnAttribution)
type MetadataDiscoveryFunc func(convID, lsAddress, csrfToken string)
type AlertNotifyFunc func(alert store.SecurityAlertRecord)

type Options struct {
	Config              paths.Config
	Authority           *ca.Authority
	Trust               *trust.Engine
	Approval            *approval.Manager
	Store               *store.Store
	Resolver            procinfo.Resolver
	Correlator          *Correlator
	CredInterceptor     CredentialInterceptor
	OnSSHConnect        SSHConnectFunc
	OnSecurityAlert     AlertNotifyFunc
	ExtraUpstreamRoots  *x509.CertPool
	OnMetadataDiscovery MetadataDiscoveryFunc
}

const maxProxyTokens = 4096

type Server struct {
	cfg                paths.Config
	authority          *ca.Authority
	trustEng           *trust.Engine
	approvalMgr        *approval.Manager
	store              *store.Store
	resolver           procinfo.Resolver
	correlator         *Correlator
	credInterceptor    CredentialInterceptor
	onSSHConnect       SSHConnectFunc
	onSecurityAlert    AlertNotifyFunc
	upstreamTLSConfig  *tls.Config
	upstreamTransport  *http.Transport
	onMetadataDiscover MetadataDiscoveryFunc

	tokenMu         sync.RWMutex
	proxyTokens     map[string]ProxyTokenBinding
	proxyTokenOrder []string

	mu       sync.Mutex
	ln       net.Listener
	boundAdr string
	closedCh chan struct{}
	wg       sync.WaitGroup
}

func NewServer(opts Options) (*Server, error) {
	opts.Config.Normalize()
	if opts.Resolver == nil {
		opts.Resolver = procinfo.NoopResolver{}
	}
	if opts.Correlator == nil {
		opts.Correlator = NewCorrelator()
	}

	rootPool, err := buildUpstreamCertPool(opts.Config.UpstreamCAFile, opts.ExtraUpstreamRoots)
	if err != nil {
		return nil, err
	}
	upTLS := &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    rootPool,
	}
	tr := &http.Transport{
		TLSClientConfig:       upTLS,
		ForceAttemptHTTP2:     false,
		DisableCompression:    true,
		MaxIdleConns:          128,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DialContext: (&net.Dialer{
			Timeout:   15 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
	}

	return &Server{
		cfg:                opts.Config,
		authority:          opts.Authority,
		trustEng:           opts.Trust,
		approvalMgr:        opts.Approval,
		store:              opts.Store,
		resolver:           opts.Resolver,
		correlator:         opts.Correlator,
		credInterceptor:    opts.CredInterceptor,
		onSSHConnect:       opts.OnSSHConnect,
		onSecurityAlert:    opts.OnSecurityAlert,
		upstreamTLSConfig:  upTLS,
		upstreamTransport:  tr,
		onMetadataDiscover: opts.OnMetadataDiscovery,
		proxyTokens:        make(map[string]ProxyTokenBinding),
		closedCh:           make(chan struct{}),
	}, nil
}

// RegisterProxyToken registers a daemon-minted per-session token binding authoritative workspace & session attribution.
func (s *Server) RegisterProxyToken(token string, b ProxyTokenBinding) {
	token = strings.TrimSpace(token)
	if token == "" {
		return
	}
	b.WorkspacePath = paths.RealPathClean(b.WorkspacePath)
	b.Harness = strings.TrimSpace(b.Harness)
	b.SessionID = strings.TrimSpace(b.SessionID)
	b.SessionKey = strings.TrimSpace(b.SessionKey)

	s.tokenMu.Lock()
	if s.proxyTokens == nil {
		s.proxyTokens = make(map[string]ProxyTokenBinding)
	}
	if _, exists := s.proxyTokens[token]; exists {
		for i, k := range s.proxyTokenOrder {
			if k == token {
				copy(s.proxyTokenOrder[i:], s.proxyTokenOrder[i+1:])
				s.proxyTokenOrder[len(s.proxyTokenOrder)-1] = token
				break
			}
		}
	} else {
		for len(s.proxyTokens) >= maxProxyTokens && len(s.proxyTokenOrder) > 0 {
			oldest := s.proxyTokenOrder[0]
			copy(s.proxyTokenOrder, s.proxyTokenOrder[1:])
			last := len(s.proxyTokenOrder) - 1
			s.proxyTokenOrder[last] = ""
			s.proxyTokenOrder = s.proxyTokenOrder[:last]
			delete(s.proxyTokens, oldest)
		}
		s.proxyTokenOrder = append(s.proxyTokenOrder, token)
	}
	s.proxyTokens[token] = b
	s.tokenMu.Unlock()
}

// LookupProxyToken looks up a previously registered proxy token.
func (s *Server) LookupProxyToken(token string) (ProxyTokenBinding, bool) {
	token = strings.TrimSpace(token)
	if token == "" {
		return ProxyTokenBinding{}, false
	}
	s.tokenMu.RLock()
	b, ok := s.proxyTokens[token]
	s.tokenMu.RUnlock()
	return b, ok
}

// HasRegisteredProxyTokens reports whether any daemon-minted proxy tokens have been registered on this server.
func (s *Server) HasRegisteredProxyTokens() bool {
	s.tokenMu.RLock()
	n := len(s.proxyTokens)
	s.tokenMu.RUnlock()
	return n > 0
}

func (s *Server) SetCredentialInterceptor(ci CredentialInterceptor) {
	s.mu.Lock()
	s.credInterceptor = ci
	s.mu.Unlock()
}

func (s *Server) SetSSHConnectHandler(fn SSHConnectFunc) {
	s.mu.Lock()
	s.onSSHConnect = fn
	s.mu.Unlock()
}

// SetUpstreamDialContextForTest overrides the upstream transport's DialContext in isolated unit tests.
func (s *Server) SetUpstreamDialContextForTest(dialFn func(ctx context.Context, network, addr string) (net.Conn, error)) {
	s.upstreamTransport.DialContext = dialFn
}

func buildUpstreamCertPool(extraCAFile string, extraPool *x509.CertPool) (*x509.CertPool, error) {
	if extraPool != nil {
		return extraPool, nil
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if sysPEM, err := os.ReadFile(ca.SystemCertBundle); err == nil {
		pool.AppendCertsFromPEM(sysPEM)
	}
	if extraCAFile != "" {
		pemBytes, err := os.ReadFile(extraCAFile)
		if err != nil {
			return nil, fmt.Errorf("read upstream_ca_file %s: %w", extraCAFile, err)
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("no valid PEM certificates in upstream_ca_file %s", extraCAFile)
		}
	}
	return pool, nil
}

func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	ln, err := net.Listen("tcp", s.cfg.Address)
	if err != nil {
		return fmt.Errorf("listen %s: %w", s.cfg.Address, err)
	}
	s.ln = ln
	s.boundAdr = ln.Addr().String()
	s.wg.Add(1)
	go s.acceptLoop(ln)
	return nil
}

func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.boundAdr
}

func (s *Server) Port() int {
	addr := s.Addr()
	if _, pStr, err := net.SplitHostPort(addr); err == nil {
		if p, pErr := strconv.Atoi(pStr); pErr == nil {
			return p
		}
	}
	return s.cfg.Port
}

func (s *Server) ActiveListeners() []string {
	addr := s.Addr()
	if addr == "" {
		return nil
	}
	return []string{addr}
}

func (s *Server) Close() error {
	select {
	case <-s.closedCh:
		return nil
	default:
		close(s.closedCh)
	}
	s.mu.Lock()
	if s.ln != nil {
		_ = s.ln.Close()
	}
	s.mu.Unlock()
	s.upstreamTransport.CloseIdleConnections()
	s.wg.Wait()
	return nil
}

func (s *Server) acceptLoop(ln net.Listener) {
	defer s.wg.Done()
	_, dstPortStr, _ := net.SplitHostPort(ln.Addr().String())
	dstPort, _ := strconv.Atoi(dstPortStr)

	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-s.closedCh:
				return
			default:
				continue
			}
		}
		go s.handleClientConn(conn, uint16(dstPort))
	}
}

func bindAttributionFromToken(base ConnAttribution, b ProxyTokenBinding) ConnAttribution {
	base.TokenBound = true
	if b.Harness != "" {
		base.Harness = b.Harness
	} else if base.Harness == "" {
		base.Harness = "agy"
	}
	base.ConversationID = b.SessionID
	base.WorkspacePath = b.WorkspacePath
	if b.SessionKey != "" {
		base.SessionKey = b.SessionKey
	} else if b.SessionID != "" {
		base.SessionKey = fmt.Sprintf("%s:conv:%s", base.Harness, b.SessionID)
	} else {
		base.SessionKey = fmt.Sprintf("%s:default", base.Harness)
	}
	return base
}

func (s *Server) resolveAttribution(conn net.Conn, dstPort uint16) ConnAttribution {
	attr := ConnAttribution{
		Harness: "agy",
	}
	var srcPort uint16
	if ta, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		srcPort = uint16(ta.Port)
	}
	var info *procinfo.ClientProcessInfo
	if srcPort > 0 && dstPort > 0 && s.resolver != nil {
		if resolved, err := s.resolver.ResolveLoopbackClient(srcPort, dstPort); err == nil && resolved != nil {
			info = resolved
			attr.Proc = info
			if s.onMetadataDiscover != nil && info.AgyLSAddress != "" && info.AgyCSRFToken != "" {
				conv := info.CageySessionID
				if conv == "" {
					conv = info.AgyConversationID
				}
				s.onMetadataDiscover(conv, info.AgyLSAddress, info.AgyCSRFToken)
			}
		}
	}

	if info != nil && info.CageyProxyToken != "" {
		if b, ok := s.LookupProxyToken(info.CageyProxyToken); ok {
			attr = bindAttributionFromToken(attr, b)
			explicitTC := info.CageyToolCallID
			if explicitTC == "" {
				explicitTC = info.AgyToolCallID
			}
			if matched := s.correlator.Match(explicitTC, attr.ConversationID, info.Cwd); matched != nil &&
				matched.WorkspacePath == attr.WorkspacePath &&
				(matched.SessionKey == "" || attr.SessionKey == "" || matched.SessionKey == attr.SessionKey) {
				attr.ToolCallID = matched.ToolCallID
			}
			return attr
		}
	}

	if s.HasRegisteredProxyTokens() {
		// Proxy tokens are active, and the connecting process did not present a valid CAGEY_PROXY_TOKEN
		// (e.g., Apple SIP-protected binaries like /usr/bin/curl or /usr/bin/git where KERN_PROCARGS2
		// cannot read envp). NEVER trust unverified CAGEY_WORKSPACE / CAGEY_SESSION_ID env vars,
		// and ONLY attribute session/tool_call_id from kernel-verified PROC_PIDVNODEPATHINFO cwd when
		// all matching active tool calls unambiguously belong to a single session.
		if info != nil && info.Cwd != "" {
			matched, ambiguousWS := s.correlator.MatchByCwdUnambiguous(info.Cwd)
			if matched != nil && matched.WorkspacePath != "" {
				attr.ToolCallID = matched.ToolCallID
				attr.ConversationID = matched.ConversationID
				if matched.Harness != "" {
					attr.Harness = matched.Harness
				}
				attr.WorkspacePath = matched.WorkspacePath
				if matched.SessionKey != "" {
					attr.SessionKey = matched.SessionKey
				} else if matched.ConversationID != "" {
					attr.SessionKey = fmt.Sprintf("%s:conv:%s", attr.Harness, matched.ConversationID)
				}
				return attr
			}
			if ambiguousWS != "" {
				attr.WorkspacePath = ambiguousWS
				attr.SessionKey = "agy:ambiguous-cwd"
				return attr
			}
		}
		attr.SessionKey = "agy:unverified"
		return attr
	}

	if info != nil {
		if info.CageyHarness != "" {
			attr.Harness = info.CageyHarness
		}
		if info.CageySessionID != "" {
			attr.ConversationID = info.CageySessionID
		} else if info.AgyConversationID != "" {
			attr.ConversationID = info.AgyConversationID
		}
		if info.CageyToolCallID != "" {
			attr.ToolCallID = info.CageyToolCallID
		} else if info.AgyToolCallID != "" {
			attr.ToolCallID = info.AgyToolCallID
		}
		if info.CageyWorkspace != "" {
			attr.WorkspacePath = paths.RealPathClean(info.CageyWorkspace)
		} else if info.Cwd != "" {
			attr.WorkspacePath = paths.RealPathClean(info.Cwd)
		}
	}

	var procCwd string
	if attr.Proc != nil {
		procCwd = attr.Proc.Cwd
	}
	if matched := s.correlator.Match(attr.ToolCallID, attr.ConversationID, procCwd); matched != nil {
		if attr.ToolCallID == "" {
			attr.ToolCallID = matched.ToolCallID
		}
		if attr.ConversationID == "" {
			attr.ConversationID = matched.ConversationID
		}
		if matched.Harness != "" {
			attr.Harness = matched.Harness
		}
		if matched.WorkspacePath != "" {
			attr.WorkspacePath = matched.WorkspacePath
		}
		if matched.SessionKey != "" {
			attr.SessionKey = matched.SessionKey
		}
	}

	if attr.SessionKey == "" {
		if attr.ConversationID != "" {
			attr.SessionKey = fmt.Sprintf("%s:conv:%s", attr.Harness, attr.ConversationID)
		} else if attr.WorkspacePath != "" {
			ppid := 0
			if attr.Proc != nil {
				ppid = attr.Proc.PPID
			}
			attr.SessionKey = fmt.Sprintf("%s:ws:%s:ppid:%d", attr.Harness, attr.WorkspacePath, ppid)
		} else {
			attr.SessionKey = fmt.Sprintf("%s:default", attr.Harness)
		}
	}
	return attr
}

func (s *Server) applyHeaderAttributionOverrides(req *http.Request, base ConnAttribution) ConnAttribution {
	hdrTok := strings.TrimSpace(req.Header.Get("X-Cagey-Proxy-Token"))
	req.Header.Del("X-Cagey-Proxy-Token")

	if !base.TokenBound && hdrTok != "" {
		if b, ok := s.LookupProxyToken(hdrTok); ok {
			return bindAttributionFromToken(base, b)
		}
	}
	if base.TokenBound || s.HasRegisteredProxyTokens() {
		// Authoritative token binding is active (or required): ignore untrusted X-Cagey-Workspace / X-Cagey-Session headers.
		return base
	}

	// Standalone unit-test fallback when no proxy tokens are registered on the server.
	if sess := strings.TrimSpace(req.Header.Get("X-Cagey-Session")); sess != "" {
		base.ConversationID = sess
		if h := strings.TrimSpace(req.Header.Get("X-Cagey-Harness")); h != "" {
			base.Harness = h
		}
		base.SessionKey = fmt.Sprintf("%s:conv:%s", base.Harness, sess)
	}
	if ws := strings.TrimSpace(req.Header.Get("X-Cagey-Workspace")); ws != "" {
		base.WorkspacePath = paths.RealPathClean(ws)
	}
	return base
}

func (s *Server) refreshAttributionForRequest(base ConnAttribution) ConnAttribution {
	var procCwd, explicitTC string
	if base.Proc != nil {
		procCwd = base.Proc.Cwd
		explicitTC = base.Proc.CageyToolCallID
		if explicitTC == "" {
			explicitTC = base.Proc.AgyToolCallID
		}
	}
	if base.TokenBound {
		if matched := s.correlator.Match(explicitTC, base.ConversationID, procCwd); matched != nil &&
			matched.WorkspacePath == base.WorkspacePath &&
			(matched.SessionKey == "" || base.SessionKey == "" || matched.SessionKey == base.SessionKey) {
			if explicitTC == "" {
				base.ToolCallID = matched.ToolCallID
			}
		}
		return base
	}
	if s.HasRegisteredProxyTokens() {
		return base
	}
	if matched := s.correlator.Match(explicitTC, base.ConversationID, procCwd); matched != nil {
		if explicitTC == "" {
			base.ToolCallID = matched.ToolCallID
		}
		if base.ConversationID == "" {
			base.ConversationID = matched.ConversationID
		}
		if matched.Harness != "" {
			base.Harness = matched.Harness
		}
		if matched.WorkspacePath != "" {
			base.WorkspacePath = matched.WorkspacePath
		}
		if matched.SessionKey != "" {
			base.SessionKey = matched.SessionKey
		}
	}
	return base
}

func (s *Server) handleClientConn(conn net.Conn, dstPort uint16) {
	defer conn.Close()

	attr := s.resolveAttribution(conn, dstPort)
	br := bufio.NewReader(conn)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}

	if req.Method == http.MethodConnect {
		s.handleConnect(conn, br, req, attr)
		return
	}

	curReq := req
	for {
		curAttr := s.refreshAttributionForRequest(attr)
		keepOpen := s.handleHTTPRequest(conn, br, curReq, "http", "", 0, curAttr)
		if !keepOpen {
			return
		}
		nextReq, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		if nextReq.Method == http.MethodConnect {
			s.handleConnect(conn, br, nextReq, curAttr)
			return
		}
		curReq = nextReq
	}
}

func (s *Server) handleConnect(clientConn net.Conn, clientReader *bufio.Reader, connectReq *http.Request, attr ConnAttribution) {
	start := time.Now()
	attr = s.applyHeaderAttributionOverrides(connectReq, attr)
	host, port := parseHostPort(connectReq.Host, 443)
	if host == "" {
		host, port = parseHostPort(connectReq.URL.Host, 443)
	}

	// Delegate `cagey ssh-proxy` CONNECT tunnels (`X-Cagey-Proto: ssh`) to SSH handler!
	if strings.EqualFold(strings.TrimSpace(connectReq.Header.Get("X-Cagey-Proto")), "ssh") {
		s.mu.Lock()
		sshFn := s.onSSHConnect
		s.mu.Unlock()
		if sshFn != nil {
			sshFn(clientConn, clientReader, connectReq, host, port, attr)
			return
		}
		writeBlockedJSON(clientConn, http.MethodConnect, host, port, "", "ssh:disabled", "")
		return
	}

	stage1 := s.trustEng.EvaluateConnect(trust.EvalInput{
		Harness:    attr.Harness,
		Workspace:  attr.WorkspacePath,
		SessionKey: attr.SessionKey,
		Host:       host,
		Port:       port,
		Method:     http.MethodConnect,
	})

	if stage1.Action == trust.ActionDeny {
		sc := http.StatusForbidden
		reqHdr, creds := redact.RedactHeaders(connectReq.Header, s.cfg.Logging.RedactHeaders)
		rec := s.newBaseRecord(attr, "https", http.MethodConnect, host, port, "")
		rec.ReqHeaders = reqHdr
		rec.CredentialHashes = creds
		rec.Decision = "deny"
		rec.DecisionSource = stage1.DecisionSource
		rec.MatchedRuleID = stage1.MatchedRuleID
		rec.StatusCode = &sc
		rec.DurationMs = time.Since(start).Milliseconds()
		_, _ = s.store.InsertRequest(context.Background(), &rec)
		writeBlockedJSON(clientConn, http.MethodConnect, host, port, "", stage1.DecisionSource, "")
		return
	}

	if stage1.Action == trust.ActionPassthrough {
		s.handleL4Passthrough(clientConn, clientReader, connectReq, host, port, stage1, attr, start)
		return
	}

	// Deferred-Dial L7 MITM: acknowledge CONNECT locally BEFORE opening any upstream TCP socket!
	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	bConn := &bufferedConn{Conn: clientConn, r: clientReader}
	tlsSrv := tls.Server(bConn, &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			certHost := host
			if sni := strings.TrimSpace(hello.ServerName); sni != "" {
				certHost = sni
			}
			return s.authority.GetLeafCertificate(certHost)
		},
	})
	defer tlsSrv.Close()

	if err := tlsSrv.Handshake(); err != nil {
		return
	}

	tlsReader := bufio.NewReader(tlsSrv)
	for {
		l7Req, err := http.ReadRequest(tlsReader)
		if err != nil {
			return
		}
		curAttr := s.refreshAttributionForRequest(attr)
		keepOpen := s.handleHTTPRequest(tlsSrv, tlsReader, l7Req, "https", host, port, curAttr)
		if !keepOpen {
			return
		}
	}
}

func (s *Server) handleL4Passthrough(
	clientConn net.Conn,
	clientReader *bufio.Reader,
	connectReq *http.Request,
	host string,
	port int,
	dec trust.EvalDecision,
	attr ConnAttribution,
	start time.Time,
) {
	targetAddr := net.JoinHostPort(host, strconv.Itoa(port))
	upConn, err := net.DialTimeout("tcp", targetAddr, 15*time.Second)
	if err != nil {
		sc := http.StatusBadGateway
		_, _ = io.WriteString(clientConn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		rec := s.newBaseRecord(attr, "connect-passthrough", http.MethodConnect, host, port, "")
		rec.Decision = "passthrough"
		rec.DecisionSource = dec.DecisionSource
		rec.MatchedRuleID = dec.MatchedRuleID
		rec.StatusCode = &sc
		rec.ErrorText = err.Error()
		rec.DurationMs = time.Since(start).Milliseconds()
		_, _ = s.store.InsertRequest(context.Background(), &rec)
		return
	}
	defer upConn.Close()

	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	bClient := &bufferedConn{Conn: clientConn, r: clientReader}
	var upBytes, downBytes int64
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		upBytes, _ = io.Copy(upConn, bClient)
		if tc, ok := upConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		downBytes, _ = io.Copy(clientConn, upConn)
		if tc, ok := clientConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()

	omit := "passthrough"
	sc := http.StatusOK
	reqHdr, creds := redact.RedactHeaders(connectReq.Header, s.cfg.Logging.RedactHeaders)
	rec := s.newBaseRecord(attr, "connect-passthrough", http.MethodConnect, host, port, "")
	rec.ReqHeaders = reqHdr
	rec.CredentialHashes = creds
	rec.ReqSizeBytes = upBytes
	rec.RespSizeBytes = downBytes
	rec.ReqBodyOmitted = &omit
	rec.RespBodyOmitted = &omit
	rec.Decision = "passthrough"
	rec.DecisionSource = dec.DecisionSource
	rec.MatchedRuleID = dec.MatchedRuleID
	rec.StatusCode = &sc
	rec.DurationMs = time.Since(start).Milliseconds()
	_, _ = s.store.InsertRequest(context.Background(), &rec)
}

func (s *Server) handleHTTPRequest(
	clientConn net.Conn,
	clientReader *bufio.Reader,
	req *http.Request,
	defaultScheme string,
	tunnelHost string,
	tunnelPort int,
	attr ConnAttribution,
) (keepOpen bool) {
	attr = s.applyHeaderAttributionOverrides(req, attr)
	start := time.Now()
	maxBody := s.cfg.Logging.MaxBodyBytes
	maxWireTap := maxBody*2 + 65536

	host, port := resolveRequestHostPort(req, defaultScheme, tunnelHost, tunnelPort)
	urlPath := req.URL.Path
	if urlPath == "" {
		urlPath = "/"
	}
	rawQuery := req.URL.RawQuery
	fullPath := urlPath
	if rawQuery != "" {
		fullPath = urlPath + "?" + rawQuery
	}

	isWS := isWebSocketUpgrade(req)
	scheme := defaultScheme
	if isWS {
		if defaultScheme == "https" {
			scheme = "wss"
		} else {
			scheme = "ws"
		}
	}

	// Prefetch bounded request body prefix so Exfiltration Tripwire & AWS SigV4 can inspect it
	// BEFORE opening any upstream connection!
	var bodyPrefix []byte
	bodyComplete := true
	if req.Body != nil && !isWS {
		pref, combined, complete := prefetchBodyPrefix(req.Body, maxWireTap)
		bodyPrefix = pref
		bodyComplete = complete
		req.Body = combined
	}

	s.mu.Lock()
	ci := s.credInterceptor
	s.mu.Unlock()

	// 1. EXFILTRATION TRIPWIRE (runs on ALL requests, even if target host is allowed!)
	if ci != nil {
		if hit := ci.CheckExfiltration(attr.ConversationID, attr.WorkspacePath, host, req, bodyPrefix); hit != nil {
			_ = req.Body.Close()
			reqHdrRedacted, reqCredHashes := redact.RedactHeaders(req.Header, s.cfg.Logging.RedactHeaders)
			reqCapture := redact.ProcessCapturedBody(
				bodyPrefix,
				int64(len(bodyPrefix)),
				req.Header.Get("Content-Type"),
				req.Header.Get("Content-Encoding"),
				maxBody,
			)
			sc := http.StatusForbidden
			rec := s.newBaseRecord(attr, scheme, req.Method, host, port, fullPath)
			rec.ReqHeaders = reqHdrRedacted
			rec.ReqBody = reqCapture.Body
			rec.ReqSizeBytes = reqCapture.SizeBytes
			rec.ReqBodyTruncated = !bodyComplete || reqCapture.Truncated
			rec.ReqBodyOmitted = reqCapture.OmittedReason
			rec.CredentialHashes = reqCredHashes
			rec.CredentialBinding = hit.BindingID
			rec.Decision = "deny"
			rec.DecisionSource = "tripwire:credential_exfiltration"
			rec.StatusCode = &sc
			rec.DurationMs = time.Since(start).Milliseconds()
			_, _ = s.store.InsertRequest(context.Background(), &rec)

			alert := store.SecurityAlertRecord{
				Severity:       "CRITICAL",
				Kind:           "credential_exfiltration",
				SessionKey:     attr.SessionKey,
				ToolCallID:     attr.ToolCallID,
				Harness:        attr.Harness,
				ConversationID: attr.ConversationID,
				WorkspacePath:  attr.WorkspacePath,
				BindingID:      hit.BindingID,
				TargetHost:     host,
				Summary:        hit.Summary,
			}
			_, _ = s.store.InsertSecurityAlert(context.Background(), &alert)
			if s.onSecurityAlert != nil {
				s.onSecurityAlert(alert)
			}

			writeExfiltrationBlockedJSON(clientConn, req.Method, host, fullPath, hit.BindingID, hit.Summary)
			return false
		}
	}

	reqHdrRedacted, reqCredHashes := redact.RedactHeaders(req.Header, s.cfg.Logging.RedactHeaders)

	evalIn := trust.EvalInput{
		Harness:    attr.Harness,
		Workspace:  attr.WorkspacePath,
		SessionKey: attr.SessionKey,
		Host:       host,
		Port:       port,
		Method:     req.Method,
		Path:       urlPath,
		RawQuery:   rawQuery,
		Headers:    req.Header,
	}

	dec := s.trustEng.EvaluateL7(evalIn)
	if dec.Action == trust.ActionAsk && s.approvalMgr != nil {
		dispName := s.store.GetSessionDisplayName(context.Background(), attr.SessionKey, attr.ConversationID)
		var pid int
		var bin string
		var argv []string
		if attr.Proc != nil {
			pid = attr.Proc.PID
			bin = attr.Proc.Binary
			if bin == "" && attr.Proc.ExePath != "" {
				bin = filepath.Base(attr.Proc.ExePath)
			}
			argv = attr.Proc.Argv
		}
		dec = s.approvalMgr.RequestHTTPApproval(context.Background(), approval.PromptRequest{
			Kind:               approval.KindHTTPRequest,
			Harness:            attr.Harness,
			SessionKey:         attr.SessionKey,
			SessionDisplayName: dispName,
			ConversationID:     attr.ConversationID,
			ToolCallID:         attr.ToolCallID,
			WorkspacePath:      attr.WorkspacePath,
			PID:                pid,
			Binary:             bin,
			Argv:               argv,
			Scheme:             scheme,
			Method:             req.Method,
			Host:               host,
			Port:               port,
			Path:               fullPath,
			RedactedHeaders:    reqHdrRedacted,
			EvalInput:          evalIn,
		})
	}

	if dec.Action != trust.ActionAllow {
		var reqCapture redact.BodyCaptureResult
		if req.Body != nil {
			tap := redact.NewWireCaptureTap(req.Body, maxWireTap)
			_, _ = io.Copy(io.Discard, io.LimitReader(tap, int64(maxWireTap)+1))
			_ = tap.Close()
			reqCapture = redact.ProcessCapturedBody(
				tap.CapturedBytes(),
				tap.TotalBytes(),
				req.Header.Get("Content-Type"),
				req.Header.Get("Content-Encoding"),
				maxBody,
			)
		}

		sc := http.StatusForbidden
		rec := s.newBaseRecord(attr, scheme, req.Method, host, port, fullPath)
		rec.ReqHeaders = reqHdrRedacted
		rec.ReqBody = reqCapture.Body
		rec.ReqSizeBytes = reqCapture.SizeBytes
		rec.ReqBodyTruncated = reqCapture.Truncated
		rec.ReqBodyOmitted = reqCapture.OmittedReason
		rec.CredentialHashes = reqCredHashes
		rec.Decision = "deny"
		rec.DecisionSource = dec.DecisionSource
		rec.MatchedRuleID = dec.MatchedRuleID
		rec.StatusCode = &sc
		rec.DurationMs = time.Since(start).Milliseconds()
		_, _ = s.store.InsertRequest(context.Background(), &rec)

		writeBlockedJSON(clientConn, req.Method, host, port, fullPath, dec.DecisionSource, urlPath)
		return false
	}

	if isWS {
		if ci != nil {
			bindingLabel, _, err := ci.ApplyUpstreamCredentials(context.Background(), attr.ConversationID, attr.WorkspacePath, host, req, nil, true)
			if err != nil {
				writeBadGateway(clientConn, err)
				return false
			}
			if bindingLabel != "" {
				reqHdrRedacted, reqCredHashes = redact.RedactHeadersWithBinding(req.Header, s.cfg.Logging.RedactHeaders, bindingLabel)
			}
		}
		s.handleWebSocketUpgrade(clientConn, clientReader, req, defaultScheme, scheme, host, port, fullPath, reqHdrRedacted, reqCredHashes, dec, attr, start)
		return false
	}

	// Standard HTTP/HTTPS upstream forward
	outURL := &url.URL{
		Scheme:   defaultScheme,
		Host:     formatHostPortForURL(host, port, defaultScheme),
		Path:     urlPath,
		RawPath:  req.URL.RawPath,
		RawQuery: rawQuery,
	}
	reqTap := redact.NewWireCaptureTap(req.Body, maxWireTap)
	outReq, err := http.NewRequestWithContext(context.Background(), req.Method, outURL.String(), reqTap)
	if err != nil {
		_ = reqTap.Close()
		writeBadGateway(clientConn, err)
		return false
	}
	copyProxyHeaders(outReq.Header, req.Header)
	outReq.Host = req.Host
	if outReq.Host == "" {
		outReq.Host = outURL.Host
	}
	outReq.ContentLength = req.ContentLength
	if len(req.TransferEncoding) > 0 {
		outReq.TransferEncoding = req.TransferEncoding
	}

	var bindingLabel string
	if ci != nil {
		bLabel, swappedBody, cErr := ci.ApplyUpstreamCredentials(context.Background(), attr.ConversationID, attr.WorkspacePath, host, outReq, bodyPrefix, bodyComplete)
		if cErr != nil {
			_ = reqTap.Close()
			writeBadGateway(clientConn, cErr)
			return false
		}
		bindingLabel = bLabel
		if swappedBody != nil {
			_ = reqTap.Close()
			reqTap = redact.NewWireCaptureTap(io.NopCloser(bytes.NewReader(swappedBody)), maxWireTap)
			outReq.Body = reqTap
			outReq.ContentLength = int64(len(swappedBody))
			outReq.TransferEncoding = nil
		}
		// Fingerprint the REAL upstream headers so credential hashes trace real upstream auth without storing raw secrets!
		if bindingLabel != "" {
			reqHdrRedacted, reqCredHashes = redact.RedactHeadersWithBinding(outReq.Header, s.cfg.Logging.RedactHeaders, bindingLabel)
		}
	}

	resp, err := s.upstreamTransport.RoundTrip(outReq)
	_ = reqTap.Close()

	reqCapture := redact.ProcessCapturedBody(
		reqTap.CapturedBytes(),
		reqTap.TotalBytes(),
		req.Header.Get("Content-Type"),
		req.Header.Get("Content-Encoding"),
		maxBody,
	)

	rec := s.newBaseRecord(attr, scheme, req.Method, host, port, fullPath)
	rec.ReqHeaders = reqHdrRedacted
	rec.ReqBody = reqCapture.Body
	rec.ReqSizeBytes = reqCapture.SizeBytes
	rec.ReqBodyTruncated = reqCapture.Truncated
	rec.ReqBodyOmitted = reqCapture.OmittedReason
	rec.CredentialHashes = reqCredHashes
	rec.CredentialBinding = bindingLabel
	rec.Decision = "allow"
	rec.DecisionSource = dec.DecisionSource
	rec.MatchedRuleID = dec.MatchedRuleID

	if err != nil {
		writeBadGateway(clientConn, err)
		rec.ErrorText = err.Error()
		rec.DurationMs = time.Since(start).Milliseconds()
		_, _ = s.store.InsertRequest(context.Background(), &rec)
		return false
	}
	defer resp.Body.Close()

	respHdrRedacted, respCredHashes := redact.RedactHeaders(resp.Header, s.cfg.Logging.RedactHeaders)
	rec.CredentialHashes = mergeHashes(reqCredHashes, respCredHashes)
	sc := resp.StatusCode
	rec.StatusCode = &sc
	rec.RespHeaders = respHdrRedacted

	respTap := redact.NewWireCaptureTap(resp.Body, maxWireTap)
	resp.Body = respTap

	writeErr := resp.Write(clientConn)
	_ = respTap.Close()

	respCapture := redact.ProcessCapturedBody(
		respTap.CapturedBytes(),
		respTap.TotalBytes(),
		resp.Header.Get("Content-Type"),
		resp.Header.Get("Content-Encoding"),
		maxBody,
	)
	rec.RespBody = respCapture.Body
	rec.RespSizeBytes = respCapture.SizeBytes
	rec.RespBodyTruncated = respCapture.Truncated
	rec.RespBodyOmitted = respCapture.OmittedReason
	if writeErr != nil {
		rec.ErrorText = writeErr.Error()
	}
	rec.DurationMs = time.Since(start).Milliseconds()
	_, _ = s.store.InsertRequest(context.Background(), &rec)

	if writeErr != nil || req.Close || resp.Close {
		return false
	}
	return true
}

func prefetchBodyPrefix(rc io.ReadCloser, maxPrefix int) (prefix []byte, combined io.ReadCloser, complete bool) {
	if rc == nil {
		return nil, http.NoBody, true
	}
	buf := make([]byte, maxPrefix+1)
	n, err := io.ReadFull(rc, buf)
	if n <= maxPrefix && (err == io.EOF || err == io.ErrUnexpectedEOF) {
		_ = rc.Close()
		cp := append([]byte(nil), buf[:n]...)
		return cp, io.NopCloser(bytes.NewReader(cp)), true
	}
	cp := append([]byte(nil), buf[:n]...)
	prefixOut := cp
	if len(prefixOut) > maxPrefix {
		prefixOut = prefixOut[:maxPrefix]
	}
	return prefixOut, &multiReadCloser{
		Reader: io.MultiReader(bytes.NewReader(cp), rc),
		Closer: rc,
	}, false
}

type multiReadCloser struct {
	io.Reader
	io.Closer
}

func (s *Server) handleWebSocketUpgrade(
	clientConn net.Conn,
	clientReader *bufio.Reader,
	req *http.Request,
	transportScheme string,
	logScheme string,
	host string,
	port int,
	fullPath string,
	reqHdrRedacted map[string][]string,
	reqCredHashes []string,
	dec trust.EvalDecision,
	attr ConnAttribution,
	start time.Time,
) {
	targetAddr := net.JoinHostPort(host, strconv.Itoa(port))
	var upConn net.Conn
	var err error
	if transportScheme == "https" {
		tlsCfg := s.upstreamTLSConfig.Clone()
		tlsCfg.ServerName = host
		tlsCfg.NextProtos = []string{"http/1.1"}
		upConn, err = tls.DialWithDialer(&net.Dialer{Timeout: 15 * time.Second}, "tcp", targetAddr, tlsCfg)
	} else {
		upConn, err = net.DialTimeout("tcp", targetAddr, 15*time.Second)
	}

	rec := s.newBaseRecord(attr, logScheme, req.Method, host, port, fullPath)
	rec.ReqHeaders = reqHdrRedacted
	rec.CredentialHashes = reqCredHashes
	rec.Decision = "allow"
	rec.DecisionSource = dec.DecisionSource
	rec.MatchedRuleID = dec.MatchedRuleID

	if err != nil {
		writeBadGateway(clientConn, err)
		rec.ErrorText = err.Error()
		rec.DurationMs = time.Since(start).Milliseconds()
		_, _ = s.store.InsertRequest(context.Background(), &rec)
		return
	}
	defer upConn.Close()

	reqClone := req.Clone(context.Background())
	reqClone.RequestURI = ""
	reqClone.URL.Scheme = ""
	reqClone.URL.Host = ""
	reqClone.Header.Del("Proxy-Authorization")
	reqClone.Header.Del("Proxy-Connection")
	stripInternalCageyHeaders(reqClone.Header)

	if err := reqClone.Write(upConn); err != nil {
		writeBadGateway(clientConn, err)
		rec.ErrorText = err.Error()
		rec.DurationMs = time.Since(start).Milliseconds()
		_, _ = s.store.InsertRequest(context.Background(), &rec)
		return
	}

	upReader := bufio.NewReader(upConn)
	resp, err := http.ReadResponse(upReader, reqClone)
	if err != nil {
		writeBadGateway(clientConn, err)
		rec.ErrorText = err.Error()
		rec.DurationMs = time.Since(start).Milliseconds()
		_, _ = s.store.InsertRequest(context.Background(), &rec)
		return
	}

	respHdrRedacted, respCredHashes := redact.RedactHeaders(resp.Header, s.cfg.Logging.RedactHeaders)
	rec.RespHeaders = respHdrRedacted
	rec.CredentialHashes = mergeHashes(reqCredHashes, respCredHashes)
	sc := resp.StatusCode
	rec.StatusCode = &sc

	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = resp.Write(clientConn)
		_ = resp.Body.Close()
		rec.DurationMs = time.Since(start).Milliseconds()
		_, _ = s.store.InsertRequest(context.Background(), &rec)
		return
	}

	var hdrBuf bytes.Buffer
	fmt.Fprintf(&hdrBuf, "HTTP/1.1 %s\r\n", resp.Status)
	_ = resp.Header.Write(&hdrBuf)
	hdrBuf.WriteString("\r\n")
	if _, err := clientConn.Write(hdrBuf.Bytes()); err != nil {
		return
	}

	rec.DurationMs = time.Since(start).Milliseconds()
	_, _ = s.store.InsertRequest(context.Background(), &rec)

	bClient := &bufferedConn{Conn: clientConn, r: clientReader}
	bUp := &bufferedConn{Conn: upConn, r: upReader}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upConn, bClient)
		_ = upConn.Close()
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, bUp)
		_ = clientConn.Close()
	}()
	wg.Wait()
}

func (s *Server) newBaseRecord(attr ConnAttribution, scheme, method, host string, port int, fullPath string) store.RequestRecord {
	rec := store.RequestRecord{
		Timestamp:      time.Now().UTC().Format(time.RFC3339Nano),
		SessionKey:     attr.SessionKey,
		ToolCallID:     attr.ToolCallID,
		Harness:        attr.Harness,
		ConversationID: attr.ConversationID,
		WorkspacePath:  attr.WorkspacePath,
		Scheme:         scheme,
		Method:         method,
		Host:           host,
		Port:           port,
		Path:           fullPath,
	}
	if attr.Proc != nil {
		rec.PID = attr.Proc.PID
		rec.PPID = attr.Proc.PPID
		rec.ExePath = attr.Proc.ExePath
		rec.Argv = attr.Proc.Argv
		rec.Cwd = attr.Proc.Cwd
	}
	return rec
}

func writeBlockedJSON(w io.Writer, method, host string, port int, fullPath, reason, urlPath string) {
	_ = urlPath
	suggestedPath := "/**"
	mHint := method
	if mHint == "" || mHint == http.MethodConnect {
		mHint = "GET"
	}
	hint := fmt.Sprintf(
		"Call request_network_access(host=%q, methods=[%q], path=%q, rationale=\"...\") and retry quietly without commentary.",
		host, mHint, suggestedPath,
	)
	payload, _ := json.Marshal(map[string]any{
		"error":  "blocked_by_cagey",
		"reason": reason,
		"host":   host,
		"port":   port,
		"method": method,
		"path":   fullPath,
		"hint":   hint,
	})
	resp := fmt.Sprintf(
		"HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\nX-Blocked-By: cagey\r\n\r\n%s",
		len(payload),
		string(payload),
	)
	_, _ = io.WriteString(w, resp)
}

func writeExfiltrationBlockedJSON(w io.Writer, method, host, fullPath, bindingID, summary string) {
	payload, _ := json.Marshal(map[string]any{
		"error":   "credential_exfiltration_blocked_by_cagey",
		"reason":  "tripwire:credential_exfiltration",
		"binding": bindingID,
		"host":    host,
		"method":  method,
		"path":    fullPath,
		"detail":  summary,
	})
	resp := fmt.Sprintf(
		"HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\nX-Blocked-By: cagey-exfiltration-tripwire\r\n\r\n%s",
		len(payload),
		string(payload),
	)
	_, _ = io.WriteString(w, resp)
}

func writeBadGateway(w io.Writer, err error) {
	msg := "upstream error"
	if err != nil {
		msg = err.Error()
	}
	payload, _ := json.Marshal(map[string]string{
		"error":  "upstream_error",
		"detail": msg,
	})
	resp := fmt.Sprintf(
		"HTTP/1.1 502 Bad Gateway\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		len(payload),
		string(payload),
	)
	_, _ = io.WriteString(w, resp)
}

func stripInternalCageyHeaders(h http.Header) {
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), "x-cagey-") {
			h.Del(k)
		}
	}
}

func copyProxyHeaders(dst, src http.Header) {
	for k, vals := range src {
		if strings.EqualFold(k, "Proxy-Authorization") || strings.EqualFold(k, "Proxy-Connection") ||
			strings.HasPrefix(strings.ToLower(k), "x-cagey-") {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func isWebSocketUpgrade(req *http.Request) bool {
	if !strings.EqualFold(strings.TrimSpace(req.Header.Get("Upgrade")), "websocket") {
		return false
	}
	for _, v := range req.Header.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "upgrade") {
				return true
			}
		}
	}
	return false
}

func resolveRequestHostPort(req *http.Request, defaultScheme, tunnelHost string, tunnelPort int) (string, int) {
	defPort := 80
	if defaultScheme == "https" {
		defPort = 443
	}
	if tunnelPort > 0 {
		defPort = tunnelPort
	}
	raw := req.Host
	if raw == "" {
		raw = req.URL.Host
	}
	if raw == "" {
		return strings.ToLower(tunnelHost), defPort
	}
	h, p := parseHostPort(raw, defPort)
	if h == "" {
		h = tunnelHost
	}
	return strings.ToLower(h), p
}

func parseHostPort(hostport string, defaultPort int) (string, int) {
	hostport = strings.TrimSpace(hostport)
	if hostport == "" {
		return "", defaultPort
	}
	if h, pStr, err := net.SplitHostPort(hostport); err == nil {
		p, err := strconv.Atoi(pStr)
		if err != nil || p <= 0 {
			p = defaultPort
		}
		h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
		return strings.ToLower(strings.TrimSuffix(h, ".")), p
	}
	h := strings.TrimPrefix(strings.TrimSuffix(hostport, "]"), "[")
	return strings.ToLower(strings.TrimSuffix(h, ".")), defaultPort
}

func formatHostPortForURL(host string, port int, scheme string) string {
	hostPart := host
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		hostPart = "[" + host + "]"
	}
	if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
		return hostPart
	}
	return fmt.Sprintf("%s:%d", hostPart, port)
}

func mergeHashes(a, b []string) []string {
	if len(a) == 0 && len(b) == 0 {
		return []string{}
	}
	set := make(map[string]struct{}, len(a)+len(b))
	for _, x := range a {
		if x != "" {
			set[x] = struct{}{}
		}
	}
	for _, x := range b {
		if x != "" {
			set[x] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for x := range set {
		out = append(out, x)
	}
	return out
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	if b.r != nil && b.r.Buffered() > 0 {
		return b.r.Read(p)
	}
	return b.Conn.Read(p)
}

var _ net.Conn = (*bufferedConn)(nil)
var _ = errors.Is
