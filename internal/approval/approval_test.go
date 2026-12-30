package approval

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/bgeesaman/cagey/internal/paths"
	"github.com/bgeesaman/cagey/internal/trust"
)

func TestLockdownAutoDeniesAndDismissesInFlightApprovals(t *testing.T) {
	tmp := t.TempDir()
	layout, err := paths.NewLayout(filepath.Join(tmp, "cagey-home"))
	if err != nil {
		t.Fatal(err)
	}
	wsA := filepath.Join(tmp, "repo-a")
	wsASub := filepath.Join(wsA, "pkg")
	wsB := filepath.Join(tmp, "repo-b")
	for _, d := range []string{wsA, wsASub, wsB} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	eng, err := trust.NewEngine(trust.EngineOptions{
		Layout:             layout,
		DefaultProjectMode: trust.ProjectModeSteady,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	var cbMu sync.Mutex
	requested := make(chan PendingSnapshot, 4)
	var dismissed []string

	mgr := NewManager(eng, 10*time.Second, EventCallbacks{
		OnApprovalRequested: func(snap PendingSnapshot) {
			requested <- snap
		},
		OnApprovalDismissed: func(requestID string, resolvedBy string) {
			cbMu.Lock()
			dismissed = append(dismissed, requestID+":"+resolvedBy)
			cbMu.Unlock()
		},
	})
	defer mgr.Close()

	// 1. Launch an in-flight approval on wsASub and a queued approval on wsB
	type resPair struct {
		ok  bool
		src string
	}
	doneA := make(chan resPair, 1)
	go func() {
		ok, _, _, src := mgr.RequestGenericApprovalWithRule(context.Background(), PromptRequest{
			Kind:          KindToolRequest,
			Harness:       "claude",
			SessionKey:    "claude:conv:1",
			WorkspacePath: wsASub,
			ToolName:      "request_network_access",
			Summary:       "api.stripe.com",
		})
		doneA <- resPair{ok: ok, src: src}
	}()

	snap1 := <-requested
	if snap1.WorkspacePath != wsASub {
		t.Fatalf("expected active prompt on wsASub, got %#v", snap1)
	}

	doneB := make(chan resPair, 1)
	go func() {
		ok, _, _, src := mgr.RequestGenericApprovalWithRule(context.Background(), PromptRequest{
			Kind:          KindToolRequest,
			Harness:       "claude",
			SessionKey:    "claude:conv:2",
			WorkspacePath: wsB,
			ToolName:      "request_sandbox_mount",
			Summary:       "/tmp/cache",
		})
		doneB <- resPair{ok: ok, src: src}
	}()
	time.Sleep(30 * time.Millisecond)

	// 2. Lock down parent repo wsA -> dismisses wsASub prompt immediately and promotes wsB!
	if _, err := eng.SetProjectMode(wsA, trust.ProjectModeLockdown); err != nil {
		t.Fatal(err)
	}
	mgr.DenyPendingForLockdown(wsA)

	resA := <-doneA
	if resA.ok || resA.src != "mode:project-lockdown" {
		t.Fatalf("expected wsASub in-flight approval denied by project lockdown, got %#v", resA)
	}

	snap2 := <-requested
	if snap2.WorkspacePath != wsB {
		t.Fatalf("expected wsB prompt to become active after wsASub dismissed, got %#v", snap2)
	}

	// 3. New generic approval on locked wsA auto-denies synchronously without creating any flight
	okNew, _, _, srcNew := mgr.RequestGenericApprovalWithRule(context.Background(), PromptRequest{
		Kind:          KindToolRequest,
		Harness:       "claude",
		SessionKey:    "claude:conv:1",
		WorkspacePath: wsA,
		ToolName:      "request_network_access",
		Summary:       "evil.example.com",
	})
	if okNew || srcNew != "mode:project-lockdown" {
		t.Fatalf("expected immediate lockdown auto-deny, got ok=%v src=%q", okNew, srcNew)
	}

	// 4. Global lockdown dismisses remaining wsB prompt immediately
	if err := eng.SetGlobalMode(trust.GlobalModeLockdown); err != nil {
		t.Fatal(err)
	}
	mgr.DenyPendingForLockdown("")
	resB := <-doneB
	if resB.ok || resB.src != "mode:global-lockdown" {
		t.Fatalf("expected wsB prompt denied by global lockdown, got %#v", resB)
	}
	if mgr.ActivePending() != nil {
		t.Fatalf("expected zero pending prompts after global lockdown")
	}
}

func TestQueuedApprovalClampsCountdownToCallerDeadline(t *testing.T) {
	tmp := t.TempDir()
	layout, err := paths.NewLayout(filepath.Join(tmp, "cagey-home"))
	if err != nil {
		t.Fatal(err)
	}
	ws := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	eng, err := trust.NewEngine(trust.EngineOptions{
		Layout:             layout,
		DefaultProjectMode: trust.ProjectModeSteady,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()

	requested := make(chan PendingSnapshot, 4)
	mgr := NewManager(eng, 25*time.Second, EventCallbacks{
		OnApprovalRequested: func(snap PendingSnapshot) {
			requested <- snap
		},
	})
	mgr.SetToolTimeout(180 * time.Second)
	defer mgr.Close()

	ctx1, cancel1 := context.WithTimeout(context.Background(), 230*time.Second)
	defer cancel1()
	done1 := make(chan bool, 1)
	go func() {
		ok, _, _ := mgr.RequestGenericApproval(ctx1, PromptRequest{
			Kind:          KindToolRequest,
			Harness:       "agy",
			SessionKey:    "agy:conv:1",
			WorkspacePath: ws,
			ToolName:      "request_network_access",
			Summary:       "host1.example.com",
		})
		done1 <- ok
	}()
	snap1 := <-requested

	// Second queued prompt has only 45s remaining on its caller context (< 180s toolTimeout).
	ctx2, cancel2 := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel2()
	done2 := make(chan bool, 1)
	go func() {
		ok, _, _ := mgr.RequestGenericApproval(ctx2, PromptRequest{
			Kind:          KindToolRequest,
			Harness:       "agy",
			SessionKey:    "agy:conv:2",
			WorkspacePath: ws,
			ToolName:      "request_network_access",
			Summary:       "host2.example.com",
		})
		done2 <- ok
	}()
	time.Sleep(30 * time.Millisecond)

	if err := mgr.Resolve(snap1.RequestID, Resolution{Action: ActionDenyOnce}, "test"); err != nil {
		t.Fatal(err)
	}
	<-done1

	snap2 := <-requested
	if snap2.RemainingSeconds > 46 || snap2.RemainingSeconds < 30 {
		t.Fatalf("expected queued prompt countdown clamped to caller deadline (~45s), got %ds", snap2.RemainingSeconds)
	}
	_ = mgr.Resolve(snap2.RequestID, Resolution{Action: ActionDenyOnce}, "test")
	<-done2
}
