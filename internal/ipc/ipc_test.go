package ipc

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bgeesaman/cagey/internal/approval"
	"github.com/bgeesaman/cagey/internal/harness"
	"github.com/bgeesaman/cagey/internal/paths"
	"github.com/bgeesaman/cagey/internal/store"
	"github.com/bgeesaman/cagey/internal/trust"
)

type stubController struct {
	eng         *trust.Engine
	appr        *approval.Manager
	st          *store.Store
	bypassDefMn int
}

func (c *stubController) ActiveListeners() []string          { return []string{"127.0.0.1:11111"} }
func (c *stubController) BypassDefaultMinutes() int          { return c.bypassDefMn }
func (c *stubController) HarnessCoverage() []harness.HarnessCoverage {
	return []harness.HarnessCoverage{{Harness: "agy", Installed: true, Protected: true}}
}
func (c *stubController) ProtectHarness(harnessName string) error                 { return nil }
func (c *stubController) SetHarnessIgnored(harnessName string, ignored bool) error { return nil }
func (c *stubController) ReloadConfigIgnoredHarnesses()                           {}
func (c *stubController) TrustEngine() *trust.Engine                              { return c.eng }
func (c *stubController) ApprovalManager() *approval.Manager { return c.appr }
func (c *stubController) Store() *store.Store                { return c.st }
func (c *stubController) PrepareExec(ctx context.Context, req PrepareExecRequest) (PrepareExecResponse, error) {
	return PrepareExecResponse{}, nil
}
func (c *stubController) HandleHookPre(ctx context.Context, ev HookPreEvent) error   { return nil }
func (c *stubController) HandleHookPost(ctx context.Context, ev HookPostEvent) error { return nil }
func (c *stubController) RequestGenericApproval(ctx context.Context, p GenericPromptPayload) (bool, string, *trust.Rule, error) {
	ok, act, rule, _ := c.appr.RequestGenericApprovalWithRule(ctx, approval.PromptRequest{
		Kind:          p.Kind,
		Harness:       p.Harness,
		SessionKey:    p.SessionKey,
		WorkspacePath: p.WorkspacePath,
		ToolName:      p.ToolName,
		Summary:       p.Summary,
	})
	return ok, string(act), rule, nil
}
func (c *stubController) ExecuteHostCommand(ctx context.Context, req ExecuteHostCommandRequest) (ExecuteHostCommandResponse, error) {
	return ExecuteHostCommandResponse{}, nil
}
func (c *stubController) ApproveProposal(ctx context.Context, proposalID string, approve bool) error {
	return nil
}
func (c *stubController) TriggerConversationSync(ctx context.Context, force bool) {}

func TestIPCAdminAndUISockGlobalAndProjectModes(t *testing.T) {
	// Use a short base directory under os.TempDir() so Unix socket sun_path stays < 100 bytes.
	shortRoot, err := os.MkdirTemp("", "cgipc-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(shortRoot)

	layout, err := paths.NewLayout(filepath.Join(shortRoot, "h"))
	if err != nil {
		t.Fatal(err)
	}
	wsA := filepath.Join(shortRoot, "repo-a")
	wsB := filepath.Join(shortRoot, "repo-b")
	for _, d := range []string{wsA, wsB} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	if err := layout.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(layout.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	eng, err := trust.NewEngine(trust.EngineOptions{
		Layout:             layout,
		DefaultProjectMode: trust.ProjectModeSteady,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	appr := approval.NewManager(eng, 10*time.Second, approval.EventCallbacks{})
	defer appr.Close()

	ctrl := &stubController{eng: eng, appr: appr, st: st, bypassDefMn: 5}
	srv := NewServer(layout.AdminSockPath, layout.UISockPath, ctrl)
	if err := srv.Start(); err != nil {
		t.Fatalf("ipc Start: %v", err)
	}
	defer srv.Close()

	ctx := context.Background()

	// 1. admin.sock rejects bypass for both global and project
	for _, bad := range []AdminRequest{
		{Type: "set_mode", Mode: "bypass"},
		{Type: "set_mode", WorkspacePath: wsA, Mode: "bypass"},
	} {
		resp, err := CallAdmin(ctx, layout.AdminSockPath, bad)
		if err != nil || resp.OK {
			t.Fatalf("expected admin.sock bypass rejection for %#v, got err=%v resp=%#v", bad, err, resp)
		}
	}

	// 2. admin.sock sets project wsA to learning while wsB stays steady
	rLearn, err := CallAdmin(ctx, layout.AdminSockPath, AdminRequest{
		Type:          "set_mode",
		WorkspacePath: wsA,
		Mode:          "learning",
	})
	if err != nil || !rLearn.OK {
		t.Fatalf("set project learning failed: err=%v resp=%#v", err, rLearn)
	}
	gA, err := CallAdmin(ctx, layout.AdminSockPath, AdminRequest{Type: "get_mode", WorkspacePath: wsA})
	if err != nil || !gA.OK {
		t.Fatalf("get_mode wsA failed: %v %#v", err, gA)
	}
	if m := gA.Data.(map[string]any); m["effectiveMode"] != "learning" || m["globalMode"] != "active" {
		t.Fatalf("unexpected get_mode wsA: %#v", m)
	}

	// 3. ui.sock activates clamped 999 -> 120m bypass on wsB and global bypass, then ends them
	uiConn, err := DialUnixSocket(ctx, layout.UISockPath)
	if err != nil {
		t.Fatalf("DialUnixSocket ui.sock: %v", err)
	}
	defer uiConn.Close()
	reader := bufio.NewReader(uiConn)

	// Drain initial state_snapshot
	initLine, err := reader.ReadBytes('\n')
	if err != nil {
		t.Fatalf("read initial snapshot: %v", err)
	}
	var initSnap map[string]any
	if err := json.Unmarshal(initLine, &initSnap); err != nil || initSnap["globalMode"] != "active" {
		t.Fatalf("unexpected initial UI snapshot: %s", string(initLine))
	}

	sendUI := func(payload map[string]any) map[string]any {
		t.Helper()
		b, _ := json.Marshal(payload)
		if _, err := uiConn.Write(append(b, '\n')); err != nil {
			t.Fatalf("write ui command: %v", err)
		}
		_ = uiConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		line, err := reader.ReadBytes('\n')
		if err != nil {
			t.Fatalf("read ui response: %v", err)
		}
		var out map[string]any
		if err := json.Unmarshal(line, &out); err != nil {
			t.Fatalf("unmarshal ui msg: %v (%s)", err, string(line))
		}
		return out
	}

	_ = sendUI(map[string]any{
		"type":          "set_project_mode",
		"workspacePath": wsB,
		"mode":          "bypass",
		"bypassMinutes": 999,
	})
	_, effB, expB := eng.ProjectModeStatus(wsB)
	if effB != trust.ProjectModeBypass || expB == nil || time.Until(*expB) > 121*time.Minute || time.Until(*expB) < 118*time.Minute {
		t.Fatalf("expected wsB bypass clamped to 120m, got eff=%s exp=%v", effB, expB)
	}

	_ = sendUI(map[string]any{
		"type":          "set_project_mode",
		"workspacePath": wsB,
		"mode":          "end_bypass",
	})
	if _, effB2, _ := eng.ProjectModeStatus(wsB); effB2 != trust.ProjectModeSteady {
		t.Fatalf("expected wsB end_bypass to revert to steady, got %s", effB2)
	}

	snapGB := sendUI(map[string]any{
		"type":          "set_global_mode",
		"mode":          "bypass",
		"bypassMinutes": 15,
	})
	if snapGB["globalMode"] != "bypass" {
		t.Fatalf("expected globalMode=bypass, got %#v", snapGB)
	}

	// 4. Locking down wsA via admin.sock cancels in-flight prompt for wsA immediately
	_ = sendUI(map[string]any{"type": "set_global_mode", "mode": "active"})
	donePrompt := make(chan bool, 1)
	go func() {
		resp, _ := CallAdmin(ctx, layout.AdminSockPath, AdminRequest{
			Type: "request_generic_approval",
			GenericPrompt: &GenericPromptPayload{
				Kind:          approval.KindToolRequest,
				Harness:       "claude",
				SessionKey:    "claude:conv:a",
				WorkspacePath: wsA,
				ToolName:      "request_network_access",
				Summary:       "api.stripe.com",
			},
		})
		m, _ := resp.Data.(map[string]any)
		approved, _ := m["approved"].(bool)
		donePrompt <- approved
	}()
	for time.Now().Before(time.Now().Add(2 * time.Second)) {
		if appr.ActivePending() != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if appr.ActivePending() == nil {
		t.Fatalf("expected active pending approval on wsA")
	}

	rLock, err := CallAdmin(ctx, layout.AdminSockPath, AdminRequest{
		Type:          "set_mode",
		WorkspacePath: wsA,
		Mode:          "lockdown",
	})
	if err != nil || !rLock.OK {
		t.Fatalf("set_mode wsA lockdown failed: %v %#v", err, rLock)
	}
	if approved := <-donePrompt; approved {
		t.Fatalf("expected in-flight wsA prompt to be denied upon project lockdown")
	}
}
