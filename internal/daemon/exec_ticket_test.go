package daemon

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/bgeesaman/cagey/internal/ipc"
	"github.com/bgeesaman/cagey/internal/paths"
	"github.com/bgeesaman/cagey/internal/store"
)

func TestSecurityRegressionM2ExecTicketOrderBounded(t *testing.T) {
	d := &Daemon{
		execTickets: make(map[string]execTicket),
	}

	totalCycles := 2*maxExecTickets + 1500
	for i := 0; i < totalCycles; i++ {
		tok := fmt.Sprintf("tok-%020d", i)
		d.storeExecTicket(tok, execTicket{
			SessionKey:    "agy:conv:s1",
			Harness:       "agy",
			SessionID:     "s1",
			ToolCallID:    fmt.Sprintf("tc-%d", i),
			WorkspacePath: "/tmp/ws",
			Cwd:           "/tmp/ws",
		})
		if _, ok := d.takeExecTicket(tok); !ok {
			t.Fatalf("expected takeExecTicket(%q) to succeed at cycle %d", tok, i)
		}
		if len(d.execTicketOrder) >= 2*maxExecTickets {
			t.Fatalf("M-2 regression: execTicketOrder grew unbounded to %d at cycle %d (limit %d)",
				len(d.execTicketOrder), i, 2*maxExecTickets)
		}
	}

	if len(d.execTickets) != 0 {
		t.Fatalf("expected 0 live tickets, got %d", len(d.execTickets))
	}
	if len(d.execTicketOrder) > 1501 {
		t.Fatalf("M-2 regression: expected compacted execTicketOrder <= 1501, got %d", len(d.execTicketOrder))
	}
}

func TestSecurityRegressionM2EmptyWorkspaceTokenAndL4DropOldTicketOnPreAndH4ProxyToken(t *testing.T) {
	tmp := t.TempDir()
	layout, err := paths.NewLayout(filepath.Join(tmp, "cagey-home"))
	if err != nil {
		t.Fatal(err)
	}
	fakeHome := filepath.Join(tmp, "home")
	wsA := filepath.Join(fakeHome, "ws-a")
	wsB := filepath.Join(fakeHome, "ws-b")
	for _, dir := range []string{wsA, wsB} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	cfg := paths.DefaultConfig()
	cfg.Address = "127.0.0.1:0"
	d, err := New(Options{
		Layout:           layout,
		ConfigOverride:   &cfg,
		UserHomeOverride: fakeHome,
		SuperviseUI:      false,
	})
	if err != nil {
		t.Fatalf("daemon.New: %v", err)
	}
	defer d.Close()

	ctx := context.Background()

	// 1a. L-4: Re-running HandleHookPre on the same ToolCallID within the SAME session drops the prior in-memory execTicket!
	const oldTok = "111111111111111111111111"
	const retryTok = "222222222222222222222222"
	if err := d.HandleHookPre(ctx, ipc.HookPreEvent{
		ExecToken: oldTok,
		Record: store.ToolCallRecord{
			ToolCallID:     "tc-collide-ram",
			SessionKey:     "claude:conv:s-a",
			Harness:        "claude",
			ConversationID: "s-a",
			WorkspacePath:  wsA,
			Cwd:            wsA,
			ToolName:       "Bash",
			HookDecision:   "allow",
			Status:         "running",
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := d.HandleHookPre(ctx, ipc.HookPreEvent{
		ExecToken: retryTok,
		Record: store.ToolCallRecord{
			ToolCallID:     "tc-collide-ram",
			SessionKey:     "claude:conv:s-a",
			Harness:        "claude",
			ConversationID: "s-a",
			WorkspacePath:  wsA,
			Cwd:            wsA,
			ToolName:       "Bash",
			HookDecision:   "allow",
			Status:         "running",
		},
	}); err != nil {
		t.Fatal(err)
	}

	if _, ok := d.takeExecTicket(oldTok); ok {
		t.Fatalf("L-4 regression: stale in-memory ticket %q survived same-session HandleHookPre retry!", oldTok)
	}
	if _, err := d.PrepareExec(ctx, ipc.PrepareExecRequest{ExecToken: oldTok}); err == nil {
		t.Fatalf("L-4 regression: PrepareExec succeeded on overwritten same-session token %q!", oldTok)
	}
	gotRetryTicket, ok := d.takeExecTicket(retryTok)
	if !ok || paths.RealPathClean(gotRetryTicket.WorkspacePath) != paths.RealPathClean(wsA) {
		t.Fatalf("expected retry ticket in RAM bound to wsA, got ok=%v ticket=%+v", ok, gotRetryTicket)
	}

	// 2. M-2: ExecToken whose ticket has empty WorkspacePath MUST fail closed in PrepareExec
	// (even if caller passes req.WorkspacePath = wsA)!
	const emptyWSTok = "333333333333333333333333"
	if err := d.HandleHookPre(ctx, ipc.HookPreEvent{
		ExecToken: emptyWSTok,
		Record: store.ToolCallRecord{
			ToolCallID:     "tc-empty-ws",
			SessionKey:     "agy:default",
			Harness:        "agy",
			ConversationID: "default",
			WorkspacePath:  "",
			Cwd:            "",
			ToolName:       "run_command",
			HookDecision:   "allow",
			Status:         "running",
		},
	}); err != nil {
		t.Fatal(err)
	}
	if resp, err := d.PrepareExec(ctx, ipc.PrepareExecRequest{
		ExecToken:     emptyWSTok,
		WorkspacePath: wsA,
		Cwd:           wsA,
	}); err == nil || !strings.Contains(err.Error(), "empty workspace") {
		t.Fatalf("M-2 regression: expected fail-closed empty workspace error, got resp=%+v err=%v", resp, err)
	}

	// Also verify cold SQLite path (ticket not in RAM) with empty WorkspacePath fails closed!
	const emptyWSTokCold = "444444444444444444444444"
	if err := d.Store().InsertToolCallPre(ctx, store.ToolCallRecord{
		ToolCallID:     "tc-empty-ws-cold",
		SessionKey:     "agy:default",
		Harness:        "agy",
		ConversationID: "default",
		WorkspacePath:  "",
		Cwd:            "",
		ToolName:       "run_command",
		HookDecision:   "allow",
		Status:         "running",
		ExecToken:      emptyWSTokCold,
	}); err != nil {
		t.Fatal(err)
	}
	if resp, err := d.PrepareExec(ctx, ipc.PrepareExecRequest{
		ExecToken:     emptyWSTokCold,
		WorkspacePath: wsA,
	}); err == nil || !strings.Contains(err.Error(), "empty workspace") {
		t.Fatalf("M-2 regression (cold SQLite): expected fail-closed empty workspace error, got resp=%+v err=%v", resp, err)
	}

	// 3. H-4: ensureSessionProxyToken mints 128-bit (32-hex) token, registers on ProxyServer, reuses per (sessionKey, ws),
	// and isolates distinct workspaces even if sessionKey is shared!
	hex32 := regexp.MustCompile(`^[0-9a-f]{32}$`)
	ptA1 := d.ensureSessionProxyToken("agy:conv:default", "default", "agy", paths.RealPathClean(wsA))
	ptA2 := d.ensureSessionProxyToken("agy:conv:default", "default", "agy", paths.RealPathClean(wsA))
	ptB := d.ensureSessionProxyToken("agy:conv:default", "default", "agy", paths.RealPathClean(wsB))
	if !hex32.MatchString(ptA1) || !hex32.MatchString(ptB) {
		t.Fatalf("H-4 regression: expected 32-hex (128-bit) proxy tokens, got %q and %q", ptA1, ptB)
	}
	if ptA1 != ptA2 {
		t.Fatalf("expected same (sessionKey, ws) to reuse proxy token (%q != %q)", ptA1, ptA2)
	}
	if ptA1 == ptB {
		t.Fatalf("H-4 regression: distinct workspaces received identical proxy token %q!", ptA1)
	}
	bA, okA := d.ProxyServer().LookupProxyToken(ptA1)
	bB, okB := d.ProxyServer().LookupProxyToken(ptB)
	if !okA || bA.WorkspacePath != paths.RealPathClean(wsA) || !okB || bB.WorkspacePath != paths.RealPathClean(wsB) {
		t.Fatalf("H-4 regression: unexpected proxy token bindings: bA=%+v (ok=%v) bB=%+v (ok=%v)", bA, okA, bB, okB)
	}
}

func TestSection5P1OverlappingToolCallIDAcrossSessionsAndBoundedSessionProxyTokens(t *testing.T) {
	tmp, err := os.MkdirTemp("", "cgp1tc-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmp)

	layout, err := paths.NewLayout(filepath.Join(tmp, "ch"))
	if err != nil {
		t.Fatal(err)
	}
	fakeHome := filepath.Join(tmp, "home")
	wsA := filepath.Join(fakeHome, "ws-a")
	wsB := filepath.Join(fakeHome, "ws-b")
	for _, dir := range []string{wsA, wsB} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	cfg := paths.DefaultConfig()
	cfg.Address = "127.0.0.1:0"
	d, err := New(Options{
		Layout:           layout,
		ConfigOverride:   &cfg,
		UserHomeOverride: fakeHome,
		SuperviseUI:      false,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	hostTmpWritable := false
	if probeDir, pErr := os.MkdirTemp("/private/tmp", "cg-p1probe-"); pErr == nil {
		_ = os.RemoveAll(probeDir)
		hostTmpWritable = true
	}

	ctx := context.Background()

	// Helper that runs PrepareExec (or verifies token resolution when running inside an outer Seatbelt sandbox).
	prepareOrVerify := func(tok, wantSess, wantTC, wantWS string) {
		t.Helper()
		resp, err := d.PrepareExec(ctx, ipc.PrepareExecRequest{
			ExecToken:     tok,
			SessionID:     wantSess,
			WorkspacePath: wantWS,
		})
		if err != nil {
			if !hostTmpWritable && strings.Contains(err.Error(), "compile sandbox.sb:") {
				// Reaching CompileAndWrite proves token consumption AND all attribution checks passed!
				return
			}
			t.Fatalf("PrepareExec(%s) failed: %v", tok, err)
		}
		if resp.SessionID != wantSess || resp.ToolCallID != wantTC || resp.WorkspacePath != paths.RealPathClean(wantWS) {
			t.Fatalf("PrepareExec(%s) attribution mismatch: got %+v, want sess=%q tc=%q ws=%q",
				tok, resp, wantSess, wantTC, paths.RealPathClean(wantWS))
		}
	}

	const sk1 = "claude:conv:sess-1"
	const sk2 = "codex:conv:sess-2"
	scopedCall1Sess2 := store.ScopedToolCallID(sk2, "call_1")

	// Case 1: Execution Order A (sess-1 registers call_1, sess-2 registers call_1 -> sess-1 runs PrepareExec, then sess-2 runs PrepareExec).
	const tokA1 = "aaaa11110000111100001111"
	const tokA2 = "bbbb22220000222200002222"
	if reg, err := d.HandleHookPreWithTokenStatus(ctx, ipc.HookPreEvent{
		ExecToken: tokA1,
		Record: store.ToolCallRecord{
			ToolCallID:     "call_1",
			SessionKey:     sk1,
			Harness:        "claude",
			ConversationID: "sess-1",
			WorkspacePath:  wsA,
			Cwd:            wsA,
			ToolName:       "Bash",
			HookDecision:   "allow",
			Status:         "running",
		},
	}); err != nil || !reg {
		t.Fatalf("HandleHookPre(sess-1): reg=%v err=%v", reg, err)
	}
	if reg, err := d.HandleHookPreWithTokenStatus(ctx, ipc.HookPreEvent{
		ExecToken: tokA2,
		Record: store.ToolCallRecord{
			ToolCallID:     "call_1",
			SessionKey:     sk2,
			Harness:        "codex",
			ConversationID: "sess-2",
			WorkspacePath:  wsB,
			Cwd:            wsB,
			ToolName:       "exec_command",
			HookDecision:   "allow",
			Status:         "running",
		},
	}); err != nil || !reg {
		t.Fatalf("HandleHookPre(sess-2): reg=%v err=%v", reg, err)
	}

	prepareOrVerify(tokA1, "sess-1", "call_1", wsA)
	prepareOrVerify(tokA2, "sess-2", scopedCall1Sess2, wsB)
	if err := d.HandleHookPost(ctx, ipc.HookPostEvent{ToolCallID: "call_1", SessionKey: sk1}); err != nil {
		t.Fatal(err)
	}
	if err := d.HandleHookPost(ctx, ipc.HookPostEvent{ToolCallID: "call_1", SessionKey: sk2}); err != nil {
		t.Fatal(err)
	}

	// Case 2: Execution Order B (sess-1 registers call_2, sess-2 registers call_2 -> sess-2 runs PrepareExec FIRST, then sess-1 runs PrepareExec SECOND).
	const tokB1 = "cccc33330000333300003333"
	const tokB2 = "dddd44440000444400004444"
	scopedCall2Sess2 := store.ScopedToolCallID(sk2, "call_2")
	if err := d.HandleHookPre(ctx, ipc.HookPreEvent{
		ExecToken: tokB1,
		Record: store.ToolCallRecord{
			ToolCallID:     "call_2",
			SessionKey:     sk1,
			Harness:        "claude",
			ConversationID: "sess-1",
			WorkspacePath:  wsA,
			Cwd:            wsA,
			ToolName:       "Bash",
			HookDecision:   "allow",
			Status:         "running",
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := d.HandleHookPre(ctx, ipc.HookPreEvent{
		ExecToken: tokB2,
		Record: store.ToolCallRecord{
			ToolCallID:     "call_2",
			SessionKey:     sk2,
			Harness:        "codex",
			ConversationID: "sess-2",
			WorkspacePath:  wsB,
			Cwd:            wsB,
			ToolName:       "exec_command",
			HookDecision:   "allow",
			Status:         "running",
		},
	}); err != nil {
		t.Fatal(err)
	}
	prepareOrVerify(tokB2, "sess-2", scopedCall2Sess2, wsB)
	prepareOrVerify(tokB1, "sess-1", "call_2", wsA)

	// Case 3: Exact Section 5 reproduction — Session 1's PostToolUse arrives BEFORE Session 2 runs PrepareExec!
	const tokC1 = "eeee55550000555500005555"
	const tokC2 = "ffff66660000666600006666"
	scopedCall3Sess2 := store.ScopedToolCallID(sk2, "call_3")
	if err := d.HandleHookPre(ctx, ipc.HookPreEvent{
		ExecToken: tokC1,
		Record: store.ToolCallRecord{
			ToolCallID:     "call_3",
			SessionKey:     sk1,
			Harness:        "claude",
			ConversationID: "sess-1",
			WorkspacePath:  wsA,
			Cwd:            wsA,
			ToolName:       "Bash",
			HookDecision:   "allow",
			Status:         "running",
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := d.HandleHookPre(ctx, ipc.HookPreEvent{
		ExecToken: tokC2,
		Record: store.ToolCallRecord{
			ToolCallID:     "call_3",
			SessionKey:     sk2,
			Harness:        "codex",
			ConversationID: "sess-2",
			WorkspacePath:  wsB,
			Cwd:            wsB,
			ToolName:       "exec_command",
			HookDecision:   "allow",
			Status:         "running",
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Session 1 finishes (PostToolUse) BEFORE Session 2 executes!
	if err := d.HandleHookPost(ctx, ipc.HookPostEvent{
		ToolCallID: "call_3",
		SessionKey: sk1,
	}); err != nil {
		t.Fatal(err)
	}

	// Session 1's token is now dead, while Session 2's token AND correlator entry remain 100% live!
	if _, err := d.PrepareExec(ctx, ipc.PrepareExecRequest{ExecToken: tokC1}); err == nil {
		t.Fatalf("expected sess-1 token to be invalidated by sess-1 PostToolUse")
	}
	if !d.Store().HasLiveExecToken(ctx, tokC2, "codex", "sess-2", "call_3", wsB, wsB) {
		t.Fatalf("expected sess-2 HasLiveExecToken(raw 'call_3') to remain true after sess-1 PostToolUse")
	}
	if matched := d.correlator.Match("", "sess-2", wsB); matched == nil || matched.ToolCallID != scopedCall3Sess2 {
		t.Fatalf("expected sess-2 correlator entry %q to survive sess-1 PostToolUse, got %+v", scopedCall3Sess2, matched)
	}
	prepareOrVerify(tokC2, "sess-2", scopedCall3Sess2, wsB)

	// Late PostToolUse from Session 1 (or another session sk3) must NEVER finalize or corrupt Session 2's row!
	if err := d.HandleHookPost(ctx, ipc.HookPostEvent{
		ToolCallID: "call_3",
		SessionKey: "pi:conv:sess-3",
		ErrorText:  "foreign error",
	}); err != nil {
		t.Fatal(err)
	}
	recSess2, err := d.Store().GetToolCallByID(ctx, scopedCall3Sess2)
	if err != nil || recSess2 == nil || recSess2.EndedAt != "" || recSess2.ErrorText != "" {
		t.Fatalf("foreign session PostToolUse corrupted sess-2 active row: %+v (err=%v)", recSess2, err)
	}

	// Session 2's own PostToolUse finalizes Session 2's scoped row cleanly.
	if err := d.HandleHookPost(ctx, ipc.HookPostEvent{
		ToolCallID: "call_3",
		SessionKey: sk2,
	}); err != nil {
		t.Fatal(err)
	}
	recSess2Done, err := d.Store().GetToolCallByID(ctx, scopedCall3Sess2)
	if err != nil || recSess2Done == nil || recSess2Done.EndedAt == "" || recSess2Done.Status != "ok" {
		t.Fatalf("expected sess-2 PostToolUse to finalize scoped row, got %+v (err=%v)", recSess2Done, err)
	}

	// Bounded sessionProxyTokens ring: mint maxSessionProxyTokens + 200 tokens while keeping warmSession refreshed!
	canonWSA := paths.RealPathClean(wsA)
	warmTok := d.ensureSessionProxyToken("agy:conv:warm", "warm", "agy", canonWSA)
	for i := 0; i < maxSessionProxyTokens+200; i++ {
		if i%500 == 0 {
			if got := d.ensureSessionProxyToken("agy:conv:warm", "warm", "agy", canonWSA); got != warmTok {
				t.Fatalf("expected warm session proxy token %q preserved, got %q", warmTok, got)
			}
		}
		sk := fmt.Sprintf("agy:conv:cold-%d", i)
		_ = d.ensureSessionProxyToken(sk, fmt.Sprintf("cold-%d", i), "agy", canonWSA)
	}
	d.sessMu.Lock()
	sMapLen := len(d.sessionProxyTokens)
	sOrdLen := len(d.sessionProxyTokenOrder)
	d.sessMu.Unlock()
	if sMapLen != maxSessionProxyTokens || sOrdLen != maxSessionProxyTokens {
		t.Fatalf("expected sessionProxyTokens bounded at %d, got map=%d order=%d", maxSessionProxyTokens, sMapLen, sOrdLen)
	}
	if got := d.ensureSessionProxyToken("agy:conv:warm", "warm", "agy", canonWSA); got != warmTok {
		t.Fatalf("expected warm session proxy token %q to survive eviction, got %q", warmTok, got)
	}
}
