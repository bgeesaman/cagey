package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bgeesaman/cagey/internal/approval"
	"github.com/bgeesaman/cagey/internal/daemon"
	"github.com/bgeesaman/cagey/internal/hook"
	"github.com/bgeesaman/cagey/internal/ipc"
	"github.com/bgeesaman/cagey/internal/paths"
	"github.com/bgeesaman/cagey/internal/store"
	"github.com/bgeesaman/cagey/internal/trust"
)

func TestSplitMCPModesTwoStageTicketAndCodexUIApproval(t *testing.T) {
	tmp, err := os.MkdirTemp("", "cgmcp1-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmp)
	layout, err := paths.NewLayout(filepath.Join(tmp, "ch"))
	if err != nil {
		t.Fatal(err)
	}
	ws := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}

	cfg := paths.DefaultConfig()
	cfg.Address = "127.0.0.1:0"
	d, err := daemon.New(daemon.Options{
		Layout:           layout,
		ConfigOverride:   &cfg,
		UserHomeOverride: filepath.Join(tmp, "home"),
		SuperviseUI:      false,
	})
	if err != nil {
		t.Fatalf("daemon.New: %v", err)
	}
	if err := d.IPCServer().Start(); err != nil {
		_ = d.Close()
		t.Fatalf("IPCServer.Start: %v", err)
	}
	defer d.Close()

	// 1. Default coding mode exposes strictly 5 request_* tools
	codingSrv, err := New(Options{
		Layout:        layout,
		Harness:       "agy",
		ForensicsMode: false,
		WorkspacePath: ws,
		SessionID:     "conv-agy-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	listOut := runSingleJSONRPC(t, codingSrv, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if strings.Count(listOut, `"request_`) != 5 || strings.Contains(listOut, `"list_sessions"`) {
		t.Fatalf("coding MCP mode should expose strictly 5 request_* tools: %s", listOut)
	}

	// 2. Seamless `cagey-ui` flow for `agy` & `claude`: PreToolUse returns `allow` (no terminal prompt!)
	// and `cagey mcp` prompts synchronously via `cagey-ui` (`ApprovalManager`)!
	reqArgs := map[string]any{
		"host":      "api.github.com",
		"methods":   []any{"GET", "POST"},
		"path":      "/repos/**",
		"rationale": "create PR comment",
	}
	hookPayload, _ := json.Marshal(map[string]any{
		"hookEventName":  "PreToolUse",
		"conversationId": "conv-agy-1",
		"workspacePaths": []string{ws},
		"cwd":            ws,
		"toolCall": map[string]any{
			"id":   "tc-req-1",
			"name": "call_mcp_tool",
			"args": map[string]any{
				"ServerName": "cagey",
				"ToolName":   "request_network_access",
				"Arguments":  reqArgs,
			},
		},
	})
	var hookOut bytes.Buffer
	if err := hook.Execute(bytes.NewReader(hookPayload), &hookOut, hook.Options{
		Harness: "agy",
		Layout:  layout,
	}); err != nil {
		t.Fatalf("hook.Execute: %v", err)
	}
	if !strings.Contains(hookOut.String(), `"allow"`) {
		t.Fatalf("expected seamless allow from agy PreToolUse hook, got %s", hookOut.String())
	}

	resolveNextUI := func(act approval.ResolveAction) {
		go func() {
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				if pend := d.ApprovalManager().ActivePending(); pend != nil {
					_ = d.ApprovalManager().Resolve(pend.RequestID, approval.Resolution{
						Action: act,
					}, "ui")
					return
				}
				time.Sleep(15 * time.Millisecond)
			}
		}()
	}

	resolveNextUI(approval.ActionAllowProject)
	callRPC, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "request_network_access",
			"arguments": reqArgs,
		},
	})
	callResp := runSingleJSONRPC(t, codingSrv, string(callRPC))
	if !strings.Contains(callResp, `\"granted\"`) {
		t.Fatalf("expected cagey-ui approved grant to succeed, got: %s", callResp)
	}
	if len(d.TrustEngine().GetProjectProfile(ws).NetworkRules) != 1 {
		t.Fatalf("expected 1 saved project network rule")
	}

	// 2b. Single-popup `request_credential_binding` with `methods: ["GET"]` + additive `hosts` union + `Allow Session`!
	claudeSrv, err := New(Options{
		Layout:        layout,
		Harness:       "claude",
		ForensicsMode: false,
		WorkspacePath: ws,
		SessionID:     "cl-sess-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	resolveNextUI(approval.ActionAllowProject)
	cred1 := `{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"request_credential_binding","arguments":{"provider":"gcloud","hosts":["cloudresourcemanager.googleapis.com","run.googleapis.com"],"methods":["GET"],"rationale":"list GCP projects and services"}}}`
	cred1Resp := runSingleJSONRPC(t, claudeSrv, cred1)
	if !strings.Contains(cred1Resp, `\"granted\"`) {
		t.Fatalf("expected single-popup credential + network rule grant, got: %s", cred1Resp)
	}
	resolveNextUI(approval.ActionAllowProject)
	cred2 := `{"jsonrpc":"2.0","id":22,"method":"tools/call","params":{"name":"request_credential_binding","arguments":{"provider":"gcloud","hosts":["cloudscheduler.googleapis.com"],"methods":["GET"],"rationale":"add Cloud Scheduler"}}}`
	cred2Resp := runSingleJSONRPC(t, claudeSrv, cred2)
	if !strings.Contains(cred2Resp, `\"granted\"`) {
		t.Fatalf("expected second credential binding grant, got: %s", cred2Resp)
	}
	cbs := d.TrustEngine().GetProjectProfile(ws).CredentialBindings
	if len(cbs) != 1 || len(cbs[0].Hosts) != 3 {
		t.Fatalf("expected additive host union (3 pinned hosts) in trust engine, got: %#v", cbs)
	}
	// Verify L7 network access was granted for cloudscheduler.googleapis.com in the same single popup!
	evalSched := d.TrustEngine().EvaluateL7(trust.EvalInput{
		Harness:   "claude",
		Workspace: ws,
		Host:      "cloudscheduler.googleapis.com",
		Port:      443,
		Method:    "GET",
		Path:      "/v1/projects/demo/locations/us-central1/jobs",
	})
	if evalSched.Action != trust.ActionAllow {
		t.Fatalf("expected L7 GET on cloudscheduler.googleapis.com to be allowed by single-popup grant, got %#v", evalSched)
	}

	// Verify `Allow Session` (`ActionAllowOnce`) creates an in-memory session L7 rule (surviving multiple requests without saving to YAML)
	beforeRules := len(d.TrustEngine().GetProjectProfile(ws).NetworkRules)
	resolveNextUI(approval.ActionAllowOnce)
	sessNet := `{"jsonrpc":"2.0","id":23,"method":"tools/call","params":{"name":"request_network_access","arguments":{"host":"logging.googleapis.com","methods":["GET"],"rationale":"session log check"}}}`
	sessResp := runSingleJSONRPC(t, claudeSrv, sessNet)
	if !strings.Contains(sessResp, `\"granted_session\"`) {
		t.Fatalf("expected granted_session on Allow Session click, got: %s", sessResp)
	}
	if len(d.TrustEngine().GetProjectProfile(ws).NetworkRules) != beforeRules {
		t.Fatalf("Allow Session must not persist rule to project YAML")
	}
	for i := 0; i < 3; i++ {
		ev := d.TrustEngine().EvaluateL7(trust.EvalInput{
			Harness:    "claude",
			Workspace:  ws,
			SessionKey: "claude:conv:cl-sess-1",
			Host:       "logging.googleapis.com",
			Port:       443,
			Method:     "GET",
			Path:       "/v2/entries",
		})
		if ev.Action != trust.ActionAllow {
			t.Fatalf("multi-request #%d under Allow Session failed: %#v", i+1, ev)
		}
	}
	// Another session in the SAME workspace MUST NOT inherit the per-session grant!
	evOtherSess := d.TrustEngine().EvaluateL7(trust.EvalInput{
		Harness:    "claude",
		Workspace:  ws,
		SessionKey: "claude:conv:cl-sess-2",
		Host:       "logging.googleapis.com",
		Port:       443,
		Method:     "GET",
		Path:       "/v2/entries",
	})
	if evOtherSess.Action == trust.ActionAllow {
		t.Fatalf("per-session Allow Session grant leaked to a different session in the same workspace: %#v", evOtherSess)
	}

	// 2c. Operator 1-click preset widening in `cagey-ui`: agent asks for narrow literal URL
	// (`POST https://cloudresourcemanager.googleapis.com/v1/organizations:search`), and operator selects
	// `All requests to *.googleapis.com` (`CustomRule` with `Host: "*.googleapis.com"`, empty `Methods` = ANY, `Path: "/**"`)!
	go func() {
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if pend := d.ApprovalManager().ActivePending(); pend != nil {
				_ = d.ApprovalManager().Resolve(pend.RequestID, approval.Resolution{
					Action: approval.ActionCustomRule,
					CustomRule: &trust.Rule{
						Action: trust.ActionAllow,
						Scope: trust.RuleScope{
							Type:      trust.ScopeWorkspace,
							Workspace: ws,
						},
						Match: trust.RuleMatch{
							Host: "*.googleapis.com",
							Path: "/**",
						},
					},
				}, "ui")
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
	}()
	narrowReq := `{"jsonrpc":"2.0","id":24,"method":"tools/call","params":{"name":"request_network_access","arguments":{"host":"cloudresourcemanager.googleapis.com","methods":["POST"],"path":"/v1/organizations:search","rationale":"search orgs"}}}`
	narrowResp := runSingleJSONRPC(t, claudeSrv, narrowReq)
	if !strings.Contains(narrowResp, `\"granted\"`) {
		t.Fatalf("expected widened *.googleapis.com grant to succeed, got: %s", narrowResp)
	}
	for _, check := range []struct {
		host   string
		method string
		path   string
	}{
		{"cloudresourcemanager.googleapis.com", "POST", "/v1/organizations:search"},
		{"cloudresourcemanager.googleapis.com", "GET", "/v3/projects"},
		{"compute.googleapis.com", "DELETE", "/compute/v1/projects/demo/zones/us-central1-a/instances/tmp"},
	} {
		ev := d.TrustEngine().EvaluateL7(trust.EvalInput{
			Harness:   "claude",
			Workspace: ws,
			Host:      check.host,
			Port:      443,
			Method:    check.method,
			Path:      check.path,
		})
		if ev.Action != trust.ActionAllow {
			t.Fatalf("expected widened rule to allow %s %s%s, got %#v", check.method, check.host, check.path, ev)
		}
	}

	// 3. Codex flow: no PreToolUse ticket -> blocks on ApprovalManager -> resolved via UI/CLI!
	codexSrv, err := New(Options{
		Layout:        layout,
		Harness:       "codex",
		ForensicsMode: false,
		WorkspacePath: ws,
		SessionID:     "cx-sess-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if pend := d.ApprovalManager().ActivePending(); pend != nil {
				_ = d.ApprovalManager().Resolve(pend.RequestID, approval.Resolution{
					Action: approval.ActionAllowProject,
				}, "ui")
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	lhRPC := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"request_localhost_access","arguments":{"mode":"ephemeral-test","rationale":"go test local server"}}}`
	lhResp := runSingleJSONRPC(t, codexSrv, lhRPC)
	if !strings.Contains(lhResp, `\"granted\"`) || d.TrustEngine().GetProjectProfile(ws).Localhost == nil {
		t.Fatalf("expected Codex synchronous UI approval to grant localhost: %s", lhResp)
	}

	// 4. Forensics mode (`--forensics`) exposes the 10 forensic & reversible proposal tools!
	forensicSrv, err := New(Options{
		Layout:        layout,
		ForensicsMode: true,
		WorkspacePath: ws,
	})
	if err != nil {
		t.Fatal(err)
	}
	fList := runSingleJSONRPC(t, forensicSrv, `{"jsonrpc":"2.0","id":4,"method":"tools/list"}`)
	for _, wantTool := range []string{
		"list_sessions", "get_session_timeline", "query_tool_calls", "query_traffic",
		"get_request_detail", "list_blocked", "trace_credential_hash", "list_rules",
		"list_proposals", "propose_rule",
	} {
		if !strings.Contains(fList, `"`+wantTool+`"`) {
			t.Fatalf("forensics MCP missing tool %q: %s", wantTool, fList)
		}
	}

	// Queue reversible ADD proposal and approve via daemon, then undo (dismiss)!
	propResp := runSingleJSONRPC(t, forensicSrv, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"propose_rule","arguments":{"action":"allow","scope_type":"workspace","host":"pkg.go.dev","methods":["GET"],"rationale":"go doc lookup"}}}`)
	if !strings.Contains(propResp, `\"queued_for_human_approval\"`) {
		t.Fatalf("propose_rule failed: %s", propResp)
	}
	props, _ := d.Store().ListRuleProposals(context.Background(), "pending")
	if len(props) != 1 {
		t.Fatalf("expected 1 pending proposal, got %d", len(props))
	}
	beforePropRules := len(d.TrustEngine().GetProjectProfile(ws).NetworkRules)
	if err := d.ApproveProposal(context.Background(), props[0].ID, true); err != nil {
		t.Fatalf("ApproveProposal(true): %v", err)
	}
	if len(d.TrustEngine().GetProjectProfile(ws).NetworkRules) != beforePropRules+1 {
		t.Fatalf("expected %d project rules after approving proposal", beforePropRules+1)
	}
	// Undo!
	if err := d.ApproveProposal(context.Background(), props[0].ID, false); err != nil {
		t.Fatalf("ApproveProposal(false) undo: %v", err)
	}
	if len(d.TrustEngine().GetProjectProfile(ws).NetworkRules) != beforePropRules {
		t.Fatalf("expected %d project rules after undoing proposal", beforePropRules)
	}

	// 5. Mode enforcement over admin.sock & ui.sock:
	// - admin.sock rejects bypass for both global and project
	for _, badReq := range []ipc.AdminRequest{
		{Type: "set_mode", Mode: "bypass"},
		{Type: "set_mode", WorkspacePath: ws, Mode: "bypass"},
	} {
		resp, err := ipc.CallAdmin(context.Background(), layout.AdminSockPath, badReq)
		if err != nil || resp.OK {
			t.Fatalf("expected admin.sock to reject bypass (%#v), got err=%v resp=%#v", badReq, err, resp)
		}
	}

	// - admin.sock project lockdown auto-denies MCP request_* tools without queuing UI popups
	lockResp, err := ipc.CallAdmin(context.Background(), layout.AdminSockPath, ipc.AdminRequest{
		Type:          "set_mode",
		WorkspacePath: ws,
		Mode:          "lockdown",
	})
	if err != nil || !lockResp.OK {
		t.Fatalf("set project lockdown failed: err=%v resp=%#v", err, lockResp)
	}
	lockedCall := runSingleJSONRPC(t, codexSrv, `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"request_network_access","arguments":{"host":"api.stripe.com","methods":["GET"],"rationale":"should auto-deny in lockdown"}}}`)
	if !strings.Contains(lockedCall, `\"denied_by_lockdown\"`) {
		t.Fatalf("expected denied_by_lockdown response, got: %s", lockedCall)
	}
	if d.ApprovalManager().ActivePending() != nil {
		t.Fatalf("expected zero pending UI prompts during lockdown")
	}

	// - Restore project to steady, then activate clamped 999 -> 120m bypass over ui.sock
	if resp, err := ipc.CallAdmin(context.Background(), layout.AdminSockPath, ipc.AdminRequest{
		Type:          "set_mode",
		WorkspacePath: ws,
		Mode:          "steady",
	}); err != nil || !resp.OK {
		t.Fatalf("restore project steady failed: err=%v resp=%#v", err, resp)
	}
	uiConn, err := ipc.DialUnixSocket(context.Background(), layout.UISockPath)
	if err != nil {
		t.Fatalf("dial ui.sock: %v", err)
	}
	defer uiConn.Close()
	go func() { _, _ = io.Copy(io.Discard, uiConn) }()
	_, _ = uiConn.Write([]byte(`{"type":"set_project_mode","workspacePath":` + mustJSONString(ws) + `,"mode":"bypass","bypassMinutes":999}` + "\n"))
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		_, eff, exp := d.TrustEngine().ProjectModeStatus(ws)
		if eff == trust.ProjectModeBypass && exp != nil {
			rem := time.Until(*exp)
			if rem < 118*time.Minute || rem > 121*time.Minute {
				t.Fatalf("expected bypass clamped to 120m, got remaining %v", rem)
			}
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if _, eff, _ := d.TrustEngine().ProjectModeStatus(ws); eff != trust.ProjectModeBypass {
		t.Fatalf("expected project bypass active via ui.sock, got %s", eff)
	}
	_, _ = uiConn.Write([]byte(`{"type":"set_project_mode","workspacePath":` + mustJSONString(ws) + `,"mode":"end_bypass"}` + "\n"))
	endDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(endDeadline) {
		if _, eff, _ := d.TrustEngine().ProjectModeStatus(ws); eff == trust.ProjectModeSteady {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if _, eff, _ := d.TrustEngine().ProjectModeStatus(ws); eff != trust.ProjectModeSteady {
		t.Fatalf("expected project end_bypass to revert to steady, got %s", eff)
	}
}

func mustJSONString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func runSingleJSONRPC(t *testing.T, srv *Server, line string) string {
	t.Helper()
	var out bytes.Buffer
	if err := srv.Serve(context.Background(), strings.NewReader(line+"\n"), &out); err != nil {
		t.Fatalf("Serve: %v", err)
	}
	return out.String()
}

func TestAllowSessionScopesStrictlyToSessionNotWorkspace(t *testing.T) {
	shortDir, err := os.MkdirTemp("", "cgmcp-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(shortDir)

	layout, err := paths.NewLayout(filepath.Join(shortDir, "h"))
	if err != nil {
		t.Fatal(err)
	}
	ws := filepath.Join(shortDir, "code")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}

	cfg := paths.DefaultConfig()
	d, err := daemon.New(daemon.Options{
		Layout:         layout,
		ConfigOverride: &cfg,
		SuperviseUI:    false,
	})
	if err != nil {
		t.Fatalf("daemon.New: %v", err)
	}
	defer d.Close()

	ipcSrv := ipc.NewServer(layout.AdminSockPath, layout.UISockPath, d)
	if err := ipcSrv.Start(); err != nil {
		t.Fatalf("ipcSrv.Start: %v", err)
	}
	defer ipcSrv.Close()

	// Seed session #1 in SQLite so we also verify fallback inference when SessionID is "default"/empty.
	if err := d.Store().UpsertSession(context.Background(), store.SessionUpsert{
		SessionKey:     "omp:conv:sess-omp-1",
		Harness:        "omp",
		ConversationID: "sess-omp-1",
		WorkspacePath:  ws,
	}); err != nil {
		t.Fatalf("UpsertSession: %v", err)
	}

	ompSess1Srv, err := New(Options{
		Layout:        layout,
		Harness:       "omp",
		WorkspacePath: ws,
		SessionID:     "default", // exercises inferActiveSessionForWorkspace -> "sess-omp-1"
	})
	if err != nil {
		t.Fatal(err)
	}

	go func() {
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if pend := d.ApprovalManager().ActivePending(); pend != nil {
				_ = d.ApprovalManager().Resolve(pend.RequestID, approval.Resolution{
					Action: approval.ActionAllowOnce, // "Allow Session"
				}, "ui")
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()

	resp := runSingleJSONRPC(t, ompSess1Srv, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"request_network_access","arguments":{"host":"example.com","methods":["GET"],"rationale":"curl example.com"}}}`)
	if !strings.Contains(resp, `\"granted_session\"`) {
		t.Fatalf("expected granted_session, got: %s", resp)
	}

	// Verify ephemeral rule carries BOTH Workspace and SessionKey="omp:conv:sess-omp-1".
	_, ephRules := d.TrustEngine().ListRules()
	if len(ephRules) != 1 {
		t.Fatalf("expected 1 ephemeral rule, got %d", len(ephRules))
	}
	if ephRules[0].Scope.SessionKey != "omp:conv:sess-omp-1" || ephRules[0].Scope.Workspace != paths.RealPathClean(ws) {
		t.Fatalf("unexpected ephemeral rule scope: %#v", ephRules[0].Scope)
	}

	// Session #1 in ~/code is ALLOWED.
	dec1 := d.TrustEngine().EvaluateL7(trust.EvalInput{
		Harness:    "omp",
		Workspace:  ws,
		SessionKey: "omp:conv:sess-omp-1",
		Host:       "example.com",
		Port:       80,
		Method:     "GET",
		Path:       "/",
	})
	if dec1.Action != trust.ActionAllow {
		t.Fatalf("expected session #1 to be allowed, got %#v", dec1)
	}

	// Brand-new Session #2 in the SAME ~/code workspace is BLOCKED (must not leak!).
	dec2 := d.TrustEngine().EvaluateL7(trust.EvalInput{
		Harness:    "omp",
		Workspace:  ws,
		SessionKey: "omp:conv:sess-omp-2",
		Host:       "example.com",
		Port:       80,
		Method:     "GET",
		Path:       "/",
	})
	if dec2.Action != trust.ActionDeny {
		t.Fatalf("expected session #2 in same ~/code workspace to be blocked, got %#v", dec2)
	}
}
