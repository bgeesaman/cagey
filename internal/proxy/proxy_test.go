package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bgeesaman/cagey/internal/approval"
	"github.com/bgeesaman/cagey/internal/ca"
	"github.com/bgeesaman/cagey/internal/paths"
	"github.com/bgeesaman/cagey/internal/procinfo"
	"github.com/bgeesaman/cagey/internal/store"
	"github.com/bgeesaman/cagey/internal/trust"
)

func TestDeferredDialZeroTrustFailFastAndProjectAllow(t *testing.T) {
	tmp := t.TempDir()
	layout, err := paths.NewLayout(filepath.Join(tmp, "cagey"))
	if err != nil {
		t.Fatal(err)
	}
	ws := filepath.Join(tmp, "project")
	auth, err := ca.Ensure(layout)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(layout.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	trustEng, err := trust.NewEngine(trust.EngineOptions{
		Layout:             layout,
		DefaultProjectMode: trust.ProjectModeSteady,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer trustEng.Close()

	var upstreamHits atomic.Int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	upPool := x509.NewCertPool()
	upPool.AddCert(upstream.Certificate())

	cfg := paths.DefaultConfig()
	cfg.Address = "127.0.0.1:0"

	srv, err := NewServer(Options{
		Config:             cfg,
		Authority:          auth,
		Trust:              trustEng,
		Approval:           approval.NewManager(trustEng, 0, approval.EventCallbacks{}),
		Store:              st,
		ExtraUpstreamRoots: upPool,
		Resolver: procinfo.FuncResolver(func(srcPort, dstPort uint16) (*procinfo.ClientProcessInfo, error) {
			return &procinfo.ClientProcessInfo{
				PID:            1234,
				CageySessionID: "sess-1",
				CageyHarness:   "claude",
				CageyWorkspace: ws,
			}, nil
		}),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Close()

	proxyURL, _ := url.Parse("http://" + srv.Addr())
	clientPool := x509.NewCertPool()
	clientPool.AddCert(auth.RootCert())
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: clientPool},
		},
	}

	// 1. Unlisted HTTPS request returns 0ms structured 403 WITHOUT ever dialing upstream!
	resp1, err := client.Get(upstream.URL + "/v1/hello")
	if err != nil {
		t.Fatalf("GET blocked: %v", err)
	}
	body1, _ := io.ReadAll(resp1.Body)
	resp1.Body.Close()
	if resp1.StatusCode != http.StatusForbidden {
		t.Fatalf("status=%d, want 403 (body=%s)", resp1.StatusCode, string(body1))
	}
	if upstreamHits.Load() != 0 {
		t.Fatalf("deferred-dial violated: upstream received %d hits on denied request!", upstreamHits.Load())
	}
	var errPayload map[string]any
	if err := json.Unmarshal(body1, &errPayload); err != nil {
		t.Fatalf("invalid 403 JSON: %v (%s)", err, string(body1))
	}
	if !strings.Contains(errPayload["hint"].(string), "request_network_access") {
		t.Fatalf("403 missing MCP hint: %#v", errPayload)
	}

	// 2. Add project network rule -> immediate 200 OK
	upURL, _ := url.Parse(upstream.URL)
	if _, err := trustEng.AddProjectNetworkRule(ws, trust.Rule{
		Action: trust.ActionAllow,
		Match: trust.RuleMatch{
			Host:    upURL.Hostname(),
			Methods: []string{"GET"},
			Path:    "/v1/**",
		},
	}); err != nil {
		t.Fatalf("AddProjectNetworkRule: %v", err)
	}

	resp2, err := client.Get(upstream.URL + "/v1/hello")
	if err != nil {
		t.Fatalf("GET allowed: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || upstreamHits.Load() != 1 {
		t.Fatalf("expected 200 OK & 1 upstream hit, got status=%d hits=%d body=%s", resp2.StatusCode, upstreamHits.Load(), string(body2))
	}
}

type fakePortConn struct {
	net.Conn
	srcPort int
	dstPort int
}

func (f *fakePortConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: f.srcPort}
}

func (f *fakePortConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: f.dstPort}
}

func TestSecurityRegressionH4ProxyTokenPreventsWorkspaceSpoofingAndL3CorrelatorPrune(t *testing.T) {
	tmp := t.TempDir()
	layout, err := paths.NewLayout(filepath.Join(tmp, "cagey"))
	if err != nil {
		t.Fatal(err)
	}
	wsTrustedA := filepath.Join(tmp, "trusted-project-a")
	wsUntrustedB := filepath.Join(tmp, "untrusted-project-b")
	for _, dir := range []string{wsTrustedA, wsUntrustedB} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	auth, err := ca.Ensure(layout)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(layout.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	trustEng, err := trust.NewEngine(trust.EngineOptions{
		Layout:             layout,
		DefaultProjectMode: trust.ProjectModeSteady,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer trustEng.Close()

	// Grant L7 network access ONLY to Trusted Project A!
	if _, err := trustEng.AddProjectNetworkRule(wsTrustedA, trust.Rule{
		Action: trust.ActionAllow,
		Match: trust.RuleMatch{
			Host:    "api.trusted.internal",
			Methods: []string{"GET"},
			Path:    "/v1/**",
		},
	}); err != nil {
		t.Fatal(err)
	}

	// In-memory TLS upstream over net.Pipe() (runs inside any Seatbelt sandbox without needing TCP bind!)
	upAuth, err := ca.Generate(func() *paths.Layout {
		l, _ := paths.NewLayout(filepath.Join(tmp, "up-ca"))
		return l
	}())
	if err != nil {
		t.Fatal(err)
	}
	upPool := x509.NewCertPool()
	upPool.AddCert(upAuth.RootCert())

	var leakedCageyHeaders atomic.Int32
	var upstreamHits atomic.Int32
	dialInMemUpstream := func(ctx context.Context, network, addr string) (net.Conn, error) {
		cClient, cServer := net.Pipe()
		go func() {
			defer cServer.Close()
			tlsConn := tls.Server(cServer, &tls.Config{
				GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
					return upAuth.GetLeafCertificate("api.trusted.internal")
				},
			})
			if err := tlsConn.Handshake(); err != nil {
				return
			}
			br := bufio.NewReader(tlsConn)
			req, err := http.ReadRequest(br)
			if err != nil {
				return
			}
			upstreamHits.Add(1)
			for k := range req.Header {
				if strings.HasPrefix(strings.ToLower(k), "x-cagey-") {
					leakedCageyHeaders.Add(1)
				}
			}
			_, _ = io.WriteString(tlsConn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}")
		}()
		return cClient, nil
	}

	var procMu sync.Mutex
	procByPort := make(map[uint16]*procinfo.ClientProcessInfo)

	var sshMu sync.Mutex
	var lastSSHAttr ConnAttribution

	cfg := paths.DefaultConfig()
	srv, err := NewServer(Options{
		Config:             cfg,
		Authority:          auth,
		Trust:              trustEng,
		Approval:           approval.NewManager(trustEng, 0, approval.EventCallbacks{}),
		Store:              st,
		ExtraUpstreamRoots: upPool,
		Resolver: procinfo.FuncResolver(func(srcPort, dstPort uint16) (*procinfo.ClientProcessInfo, error) {
			procMu.Lock()
			info := procByPort[srcPort]
			procMu.Unlock()
			return info, nil
		}),
		OnSSHConnect: func(clientConn net.Conn, _ *bufio.Reader, _ *http.Request, _ string, _ int, attr ConnAttribution) {
			sshMu.Lock()
			lastSSHAttr = attr
			sshMu.Unlock()
			if attr.WorkspacePath == paths.RealPathClean(wsTrustedA) {
				_, _ = io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n")
			} else {
				writeBlockedJSON(clientConn, http.MethodConnect, "github.com", 22, "", "ssh:untrusted_workspace", "")
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.SetUpstreamDialContextForTest(dialInMemUpstream)
	defer srv.Close()

	const tokA = "aaaa0000111122223333444455556666"
	const tokB = "bbbb7777888899990000aaaabbbbcccc"
	srv.RegisterProxyToken(tokA, ProxyTokenBinding{
		SessionKey:    "agy:conv:sess-A",
		SessionID:     "sess-A",
		Harness:       "agy",
		WorkspacePath: wsTrustedA,
	})
	srv.RegisterProxyToken(tokB, ProxyTokenBinding{
		SessionKey:    "agy:conv:sess-B",
		SessionID:     "sess-B",
		Harness:       "agy",
		WorkspacePath: wsUntrustedB,
	})

	clientPool := x509.NewCertPool()
	clientPool.AddCert(auth.RootCert())

	doHTTPSViaPipe := func(srcPort uint16, proc *procinfo.ClientProcessInfo, connectHeaders map[string]string, reqHeaders map[string]string) (int, string) {
		t.Helper()
		procMu.Lock()
		procByPort[srcPort] = proc
		procMu.Unlock()

		cClient, cServer := net.Pipe()
		defer cClient.Close()
		go srv.handleClientConn(&fakePortConn{Conn: cServer, srcPort: int(srcPort), dstPort: 11111}, 11111)

		var connectBuf strings.Builder
		connectBuf.WriteString("CONNECT api.trusted.internal:443 HTTP/1.1\r\nHost: api.trusted.internal:443\r\n")
		for k, v := range connectHeaders {
			connectBuf.WriteString(k + ": " + v + "\r\n")
		}
		connectBuf.WriteString("\r\n")
		if _, err := io.WriteString(cClient, connectBuf.String()); err != nil {
			t.Fatalf("write CONNECT: %v", err)
		}
		br := bufio.NewReader(cClient)
		cResp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatalf("read CONNECT resp: %v", err)
		}
		if cResp.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(cResp.Body)
			_ = cResp.Body.Close()
			return cResp.StatusCode, string(b)
		}

		tlsClient := tls.Client(&bufferedConn{Conn: cClient, r: br}, &tls.Config{
			ServerName: "api.trusted.internal",
			RootCAs:    clientPool,
		})
		if err := tlsClient.Handshake(); err != nil {
			t.Fatalf("client TLS handshake: %v", err)
		}

		var getBuf strings.Builder
		getBuf.WriteString("GET /v1/secrets HTTP/1.1\r\nHost: api.trusted.internal\r\nConnection: close\r\n")
		for k, v := range reqHeaders {
			getBuf.WriteString(k + ": " + v + "\r\n")
		}
		getBuf.WriteString("\r\n")
		if _, err := io.WriteString(tlsClient, getBuf.String()); err != nil {
			t.Fatalf("write GET: %v", err)
		}
		l7Resp, err := http.ReadResponse(bufio.NewReader(tlsClient), &http.Request{Method: http.MethodGet})
		if err != nil {
			t.Fatalf("read L7 resp: %v", err)
		}
		b, _ := io.ReadAll(l7Resp.Body)
		_ = l7Resp.Body.Close()
		_ = cClient.Close()
		return l7Resp.StatusCode, string(b)
	}

	// 1. Attack 1: Untrusted Project B process (with tokB in KERN_PROCARGS2) spoofs CAGEY_WORKSPACE=wsTrustedA,
	// CAGEY_SESSION_ID=sess-A, AND sends X-Cagey-Workspace=wsTrustedA on BOTH CONNECT and inner HTTPS request -> MUST get 403!
	code1, body1 := doHTTPSViaPipe(50001, &procinfo.ClientProcessInfo{
		PID:             2001,
		Cwd:             wsTrustedA,
		CageySessionID:  "sess-A",
		CageyHarness:    "agy",
		CageyWorkspace:  wsTrustedA,
		CageyProxyToken: tokB,
	}, map[string]string{
		"X-Cagey-Workspace": wsTrustedA,
		"X-Cagey-Session":   "sess-A",
	}, map[string]string{
		"X-Cagey-Workspace": wsTrustedA,
	})
	if code1 != http.StatusForbidden || upstreamHits.Load() != 0 {
		t.Fatalf("H-4 regression (Attack 1 - modified CAGEY_WORKSPACE + spoofed headers): got status=%d hits=%d body=%s", code1, upstreamHits.Load(), body1)
	}

	// 2. Attack 2: Untrusted process strips CAGEY_PROXY_TOKEN (or sets forged token) and sets CAGEY_WORKSPACE=wsTrustedA + X-Cagey-Workspace=wsTrustedA -> MUST get 403!
	for idx, badTok := range []string{"", "forged-token-deadbeef"} {
		code2, body2 := doHTTPSViaPipe(uint16(50002+idx), &procinfo.ClientProcessInfo{
			PID:             2002 + idx,
			Cwd:             wsTrustedA,
			CageySessionID:  "sess-A",
			CageyHarness:    "agy",
			CageyWorkspace:  wsTrustedA,
			CageyProxyToken: badTok,
		}, map[string]string{
			"X-Cagey-Workspace":   wsTrustedA,
			"X-Cagey-Session":     "sess-A",
			"X-Cagey-Proxy-Token": badTok,
		}, nil)
		if code2 != http.StatusForbidden || upstreamHits.Load() != 0 {
			t.Fatalf("H-4 regression (Attack 2 - stripped/forged token %q): got status=%d hits=%d body=%s", badTok, code2, upstreamHits.Load(), body2)
		}
	}

	// 3. Attack 3: SSH CONNECT tunnel (`X-Cagey-Proto: ssh`) with spoofed `X-Cagey-Workspace: wsTrustedA` and tokB (or missing token) -> MUST get 403!
	doSSHConnect := func(srcPort uint16, hdrs map[string]string) int {
		t.Helper()
		cClient, cServer := net.Pipe()
		defer cClient.Close()
		go srv.handleClientConn(&fakePortConn{Conn: cServer, srcPort: int(srcPort), dstPort: 11111}, 11111)
		var buf strings.Builder
		buf.WriteString("CONNECT github.com:22 HTTP/1.1\r\nHost: github.com:22\r\nX-Cagey-Proto: ssh\r\n")
		for k, v := range hdrs {
			buf.WriteString(k + ": " + v + "\r\n")
		}
		buf.WriteString("\r\n")
		_, _ = io.WriteString(cClient, buf.String())
		resp, err := http.ReadResponse(bufio.NewReader(cClient), &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if sc := doSSHConnect(50010, map[string]string{
		"X-Cagey-Proxy-Token": tokB,
		"X-Cagey-Workspace":   wsTrustedA,
		"X-Cagey-Session":     "sess-A",
	}); sc != http.StatusForbidden {
		t.Fatalf("H-4 regression: SSH CONNECT with tokB + spoofed X-Cagey-Workspace got %d, want 403", sc)
	}
	if sc := doSSHConnect(50011, map[string]string{
		"X-Cagey-Workspace": wsTrustedA,
		"X-Cagey-Session":   "sess-A",
	}); sc != http.StatusForbidden {
		t.Fatalf("H-4 regression: SSH CONNECT without X-Cagey-Proxy-Token + spoofed X-Cagey-Workspace got %d, want 403", sc)
	}

	// 4. Legitimate Project A HTTPS request (with tokA) and SSH CONNECT (with X-Cagey-Proxy-Token: tokA) succeed with 200 OK!
	codeOK, bodyOK := doHTTPSViaPipe(50020, &procinfo.ClientProcessInfo{
		PID:             3001,
		CageyProxyToken: tokA,
	}, nil, map[string]string{
		"X-Cagey-Proxy-Token": tokA,
	})
	if codeOK != http.StatusOK || upstreamHits.Load() != 1 || !strings.Contains(bodyOK, `"ok":true`) {
		t.Fatalf("expected 200 OK for valid tokA, got status=%d hits=%d body=%s", codeOK, upstreamHits.Load(), bodyOK)
	}
	if leakedCageyHeaders.Load() != 0 {
		t.Fatalf("H-4 regression: X-Cagey-* internal headers leaked to upstream (%d)!", leakedCageyHeaders.Load())
	}
	if sc := doSSHConnect(50021, map[string]string{
		"X-Cagey-Proxy-Token": tokA,
		"X-Cagey-Workspace":   wsUntrustedB, // even a wrong header cannot override authoritative tokA!
	}); sc != http.StatusOK {
		t.Fatalf("expected SSH CONNECT with valid tokA to succeed (200), got %d", sc)
	}
	sshMu.Lock()
	gotSSHWS := lastSSHAttr.WorkspacePath
	sshMu.Unlock()
	if gotSSHWS != paths.RealPathClean(wsTrustedA) {
		t.Fatalf("expected SSH attribution workspace=%q, got %q", paths.RealPathClean(wsTrustedA), gotSSHWS)
	}

	// Verify raw proxy tokens NEVER leaked into traffic.db!
	rawDB, err := os.ReadFile(layout.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	rawWAL, _ := os.ReadFile(layout.DBPath + "-wal")
	combined := string(rawDB) + string(rawWAL)
	if strings.Contains(combined, tokA) || strings.Contains(combined, tokB) {
		t.Fatalf("H-4 regression: raw proxy token leaked into traffic.db!")
	}

	// 5. L-3 & M-3: Correlator recognizes Codex shell tool names AND prunes synthetic `__sess__:` mapKey from c.byID!
	corr := NewCorrelator()
	corr.Start("", "codex:conv:s1", "s1", "codex", wsUntrustedB, wsUntrustedB, "exec_command")
	if matched := corr.Match("", "s1", wsUntrustedB); matched == nil || matched.ToolName != "exec_command" {
		t.Fatalf("M-3 regression: Correlator failed to match exec_command shell tool: %+v", matched)
	}
	corr.mu.Lock()
	if len(corr.byID) != 1 {
		corr.mu.Unlock()
		t.Fatalf("expected 1 entry in corr.byID, got %d", len(corr.byID))
	}
	for _, item := range corr.order {
		item.StartedAt = time.Now().UTC().Add(-20 * time.Minute)
	}
	corr.mu.Unlock()

	corr.Start("tc-fresh", "agy:conv:s2", "s2", "agy", wsTrustedA, wsTrustedA, "local_shell")
	corr.mu.RLock()
	remaining := len(corr.byID)
	_, hasFresh := corr.byID["tc-fresh"]
	corr.mu.RUnlock()
	if remaining != 1 || !hasFresh {
		t.Fatalf("L-3 regression: stale __sess__ entry was not deleted from Correlator.byID on prune (len=%d, hasFresh=%v)", remaining, hasFresh)
	}
}

func TestSection5P1ConcurrentSessionAttributionAndBoundedProxyTokens(t *testing.T) {
	tmp := t.TempDir()
	layout, err := paths.NewLayout(filepath.Join(tmp, "cagey"))
	if err != nil {
		t.Fatal(err)
	}
	ws := filepath.Join(tmp, "shared-repo")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	canonWS := paths.RealPathClean(ws)

	auth, err := ca.Ensure(layout)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(layout.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	trustEng, err := trust.NewEngine(trust.EngineOptions{
		Layout:             layout,
		DefaultProjectMode: trust.ProjectModeSteady,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer trustEng.Close()

	upAuth, err := ca.Generate(func() *paths.Layout {
		l, _ := paths.NewLayout(filepath.Join(tmp, "up-ca"))
		return l
	}())
	if err != nil {
		t.Fatal(err)
	}
	upPool := x509.NewCertPool()
	upPool.AddCert(upAuth.RootCert())

	corr := NewCorrelator()
	var procMu sync.Mutex
	procByPort := make(map[uint16]*procinfo.ClientProcessInfo)

	srv, err := NewServer(Options{
		Config:             paths.DefaultConfig(),
		Authority:          auth,
		Trust:              trustEng,
		Approval:           approval.NewManager(trustEng, 0, approval.EventCallbacks{}),
		Store:              st,
		Correlator:         corr,
		ExtraUpstreamRoots: upPool,
		Resolver: procinfo.FuncResolver(func(srcPort, dstPort uint16) (*procinfo.ClientProcessInfo, error) {
			procMu.Lock()
			info := procByPort[srcPort]
			procMu.Unlock()
			return info, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.SetUpstreamDialContextForTest(func(ctx context.Context, network, addr string) (net.Conn, error) {
		cClient, cServer := net.Pipe()
		go func() {
			defer cServer.Close()
			tlsConn := tls.Server(cServer, &tls.Config{
				GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
					return upAuth.GetLeafCertificate(hello.ServerName)
				},
			})
			if err := tlsConn.Handshake(); err != nil {
				return
			}
			if _, err := http.ReadRequest(bufio.NewReader(tlsConn)); err != nil {
				return
			}
			_, _ = io.WriteString(tlsConn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}")
		}()
		return cClient, nil
	})
	defer srv.Close()

	const tok1 = "11110000111100001111000011110000"
	const tok2 = "22220000222200002222000022220000"
	srv.RegisterProxyToken(tok1, ProxyTokenBinding{
		SessionKey:    "agy:conv:sess-1",
		SessionID:     "sess-1",
		Harness:       "agy",
		WorkspacePath: canonWS,
	})
	srv.RegisterProxyToken(tok2, ProxyTokenBinding{
		SessionKey:    "agy:conv:sess-2",
		SessionID:     "sess-2",
		Harness:       "agy",
		WorkspacePath: canonWS,
	})

	// Both sessions have active shell tool calls in the exact same workspace; sess-2 is NEWER.
	corr.Start("tc-sess-1", "agy:conv:sess-1", "sess-1", "agy", canonWS, canonWS, "run_command")
	corr.Start("tc-sess-2", "agy:conv:sess-2", "sess-2", "agy", canonWS, canonWS, "run_command")

	resolveFor := func(port uint16, info *procinfo.ClientProcessInfo) ConnAttribution {
		procMu.Lock()
		procByPort[port] = info
		procMu.Unlock()
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		return srv.resolveAttribution(&fakePortConn{Conn: c2, srcPort: int(port), dstPort: 11111}, 11111)
	}

	// Table Row 1: Working directory only (SIP binary, no token) with two concurrent sessions -> unresolved session & tool call!
	attrRow1 := resolveFor(60001, &procinfo.ClientProcessInfo{
		PID: 4001,
		Cwd: canonWS,
	})
	if attrRow1.WorkspacePath != canonWS || attrRow1.SessionKey != "agy:ambiguous-cwd" || attrRow1.ConversationID != "" || attrRow1.ToolCallID != "" {
		t.Fatalf("Row 1 (ambiguous cwd-only) misattributed across concurrent sessions: %+v", attrRow1)
	}

	// Table Row 2: First session's token, missing tool ID -> MUST resolve to sess-1 & tc-sess-1 (NEVER sess-2's tc-sess-2)!
	attrRow2 := resolveFor(60002, &procinfo.ClientProcessInfo{
		PID:             4002,
		Cwd:             canonWS,
		CageyProxyToken: tok1,
	})
	if attrRow2.SessionKey != "agy:conv:sess-1" || attrRow2.ConversationID != "sess-1" || attrRow2.ToolCallID != "tc-sess-1" {
		t.Fatalf("Row 2 (sess-1 token, missing tool ID) misattributed: %+v", attrRow2)
	}

	// Table Row 3: First session's token and tool ID -> sess-1 & tc-sess-1!
	attrRow3 := resolveFor(60003, &procinfo.ClientProcessInfo{
		PID:             4003,
		Cwd:             canonWS,
		CageyProxyToken: tok1,
		CageyToolCallID: "tc-sess-1",
	})
	if attrRow3.SessionKey != "agy:conv:sess-1" || attrRow3.ConversationID != "sess-1" || attrRow3.ToolCallID != "tc-sess-1" {
		t.Fatalf("Row 3 (sess-1 token + tool ID) misattributed: %+v", attrRow3)
	}

	// Spoofed foreign explicit tool ID (`tc-sess-2`) presented by a `tok1` (`sess-1`) process -> MUST NOT return `tc-sess-2`!
	attrSpoofTC := resolveFor(60004, &procinfo.ClientProcessInfo{
		PID:             4004,
		Cwd:             canonWS,
		CageyProxyToken: tok1,
		CageyToolCallID: "tc-sess-2",
	})
	if attrSpoofTC.ToolCallID == "tc-sess-2" || attrSpoofTC.ConversationID != "sess-1" {
		t.Fatalf("foreign explicit tool ID leaked across sessions: %+v", attrSpoofTC)
	}

	// When sess-1 finishes its tool call (`EndForSession`) while sess-2 is still running:
	// - sess-1 token without explicit tool ID MUST get ToolCallID == "" (NEVER sess-2's tc-sess-2)!
	// - SIP cwd-only now unambiguously resolves to sess-2 & tc-sess-2!
	corr.EndForSession("agy:conv:sess-1", "tc-sess-1")
	attrRow2AfterEnd := resolveFor(60005, &procinfo.ClientProcessInfo{
		PID:             4005,
		Cwd:             canonWS,
		CageyProxyToken: tok1,
	})
	if attrRow2AfterEnd.ConversationID != "sess-1" || attrRow2AfterEnd.ToolCallID != "" {
		t.Fatalf("expected empty ToolCallID when sess-1 has no active tool call (got %+v)", attrRow2AfterEnd)
	}
	attrCwdUnambig := resolveFor(60006, &procinfo.ClientProcessInfo{
		PID: 4006,
		Cwd: canonWS,
	})
	if attrCwdUnambig.SessionKey != "agy:conv:sess-2" || attrCwdUnambig.ToolCallID != "tc-sess-2" {
		t.Fatalf("expected unambiguous single-session cwd fallback to sess-2, got %+v", attrCwdUnambig)
	}

	// Verify per-session ephemeral grant isolation vs workspace persistent grant under ambiguous cwd:
	corr.Start("tc-sess-1b", "agy:conv:sess-1", "sess-1", "agy", canonWS, canonWS, "run_command")
	if _, err := trustEng.AddEphemeralRule(trust.Rule{
		Action: trust.ActionAllow,
		Scope: trust.RuleScope{
			Type:       trust.ScopeSession,
			Workspace:  canonWS,
			SessionKey: "agy:conv:sess-2",
		},
		Match: trust.RuleMatch{
			Host:    "sess2-only.example.internal",
			Methods: []string{"GET"},
			Path:    "/**",
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := trustEng.AddProjectNetworkRule(canonWS, trust.Rule{
		Action: trust.ActionAllow,
		Match: trust.RuleMatch{
			Host:    "project-wide.example.internal",
			Methods: []string{"GET"},
			Path:    "/**",
		},
	}); err != nil {
		t.Fatal(err)
	}
	ambigAttr := resolveFor(60007, &procinfo.ClientProcessInfo{PID: 4007, Cwd: canonWS})
	if decSess := trustEng.EvaluateL7(trust.EvalInput{
		Harness:    ambigAttr.Harness,
		Workspace:  ambigAttr.WorkspacePath,
		SessionKey: ambigAttr.SessionKey,
		Host:       "sess2-only.example.internal",
		Port:       443,
		Method:     "GET",
		Path:       "/secret",
	}); decSess.Action == trust.ActionAllow {
		t.Fatalf("ambiguous cwd request unexpectedly inherited sess-2's per-session grant: %+v", decSess)
	}
	if decProj := trustEng.EvaluateL7(trust.EvalInput{
		Harness:    ambigAttr.Harness,
		Workspace:  ambigAttr.WorkspacePath,
		SessionKey: ambigAttr.SessionKey,
		Host:       "project-wide.example.internal",
		Port:       443,
		Method:     "GET",
		Path:       "/ok",
	}); decProj.Action != trust.ActionAllow {
		t.Fatalf("expected project-wide persistent rule to work under ambiguous cwd, got %+v", decProj)
	}

	// Bounded proxyTokens ring: insert maxProxyTokens + 200 tokens while keeping tok1 warm via LRU refresh!
	for i := 0; i < maxProxyTokens+200; i++ {
		if i%500 == 0 {
			srv.RegisterProxyToken(tok1, ProxyTokenBinding{
				SessionKey:    "agy:conv:sess-1",
				SessionID:     "sess-1",
				Harness:       "agy",
				WorkspacePath: canonWS,
			})
		}
		srv.RegisterProxyToken(
			"ephtok-"+strings.Repeat("0", 16)+itoaTest(i),
			ProxyTokenBinding{
				SessionKey:    "agy:conv:eph-" + itoaTest(i),
				SessionID:     "eph-" + itoaTest(i),
				Harness:       "agy",
				WorkspacePath: canonWS,
			},
		)
	}
	srv.tokenMu.RLock()
	gotMapLen := len(srv.proxyTokens)
	gotOrderLen := len(srv.proxyTokenOrder)
	srv.tokenMu.RUnlock()
	if gotMapLen != maxProxyTokens || gotOrderLen != maxProxyTokens {
		t.Fatalf("expected proxyTokens bounded at %d, got map=%d order=%d", maxProxyTokens, gotMapLen, gotOrderLen)
	}
	if _, ok := srv.LookupProxyToken(tok1); !ok {
		t.Fatalf("expected warm LRU token tok1 to survive eviction")
	}
	if _, ok := srv.LookupProxyToken("ephtok-" + strings.Repeat("0", 16) + "0"); ok {
		t.Fatalf("expected oldest cold proxy token to be evicted")
	}
}

func itoaTest(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
