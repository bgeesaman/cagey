package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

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
