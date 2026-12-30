package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestStoreUnifiedSchemaAndTimeline(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "traffic.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	ctx := context.Background()
	sk := "agy:conv:c-100"
	ws := t.TempDir()

	if err := st.InsertToolCallPre(ctx, ToolCallRecord{
		ToolCallID:     "tc-1",
		SessionKey:     sk,
		Harness:        "agy",
		ConversationID: "c-100",
		WorkspacePath:  ws,
		StartedAt:      "2026-12-28T12:00:00Z",
		ToolName:       "run_command",
		BypassStripped: true,
		TargetSummary:  "curl https://api.github.com",
		HookDecision:   "allow",
	}); err != nil {
		t.Fatalf("InsertToolCallPre: %v", err)
	}

	sc := 200
	if _, err := st.InsertRequest(ctx, &RequestRecord{
		Timestamp:         "2026-12-28T12:00:01Z",
		SessionKey:        sk,
		ToolCallID:        "tc-1",
		Harness:           "agy",
		ConversationID:    "c-100",
		WorkspacePath:     ws,
		Scheme:            "https",
		Method:            "GET",
		Host:              "api.github.com",
		Port:              443,
		Path:              "/user",
		CredentialHashes:  []string{"deadbeef"},
		CredentialBinding: "gh:default",
		Decision:          "allow",
		DecisionSource:    "project:net-1",
		StatusCode:        &sc,
	}); err != nil {
		t.Fatalf("InsertRequest: %v", err)
	}

	if _, err := st.InsertSSHEvent(ctx, &SSHEventRecord{
		Timestamp:      "2026-12-28T12:00:02Z",
		SessionKey:     sk,
		Harness:        "agy",
		ConversationID: "c-100",
		WorkspacePath:  ws,
		Kind:           "git-sign",
		KeyFingerprint: "SHA256:testfp",
		Namespace:      "git",
		Decision:       "allow",
	}); err != nil {
		t.Fatalf("InsertSSHEvent: %v", err)
	}

	if _, err := st.InsertSecurityAlert(ctx, &SecurityAlertRecord{
		Timestamp:      "2026-12-28T12:00:03Z",
		Severity:       "CRITICAL",
		Kind:           "credential_exfiltration",
		SessionKey:     sk,
		Harness:        "agy",
		ConversationID: "c-100",
		WorkspacePath:  ws,
		BindingID:      "gh:default",
		TargetHost:     "evil.example.com",
		Summary:        "Synthetic gh token sent to non-pinned host evil.example.com",
	}); err != nil {
		t.Fatalf("InsertSecurityAlert: %v", err)
	}

	if err := st.FinalizeToolCallPost(ctx, "tc-1", time.Date(2026, 12, 28, 12, 0, 4, 0, time.UTC), ""); err != nil {
		t.Fatalf("FinalizeToolCallPost: %v", err)
	}

	tl, err := st.GetSessionTimeline(ctx, sk, "", "", 50)
	if err != nil {
		t.Fatalf("GetSessionTimeline: %v", err)
	}
	if len(tl) != 4 {
		t.Fatalf("expected 4 interleaved timeline events, got %d", len(tl))
	}
	if tl[0].EventType != "tool_call" || tl[1].EventType != "http_request" || tl[2].EventType != "ssh_event" || tl[3].EventType != "security_alert" {
		t.Fatalf("unexpected timeline ordering: %#v", tl)
	}

	hits, err := st.TraceCredentialHash(ctx, "dead")
	if err != nil || len(hits) != 1 || hits[0].CredentialBinding != "gh:default" {
		t.Fatalf("TraceCredentialHash failed: err=%v hits=%#v", err, hits)
	}
}

func TestSecurityRegressionH5UniqueExecTokenAndM3ConflictAndM5Concurrency(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "traffic.db")

	// M-5: Concurrent Open(dbPath) / migrateSchema across 8 goroutines must succeed without errors.
	var openWG sync.WaitGroup
	openErrs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		openWG.Add(1)
		go func() {
			defer openWG.Done()
			s, err := Open(dbPath)
			if err != nil {
				openErrs <- err
				return
			}
			_ = s.Close()
		}()
	}
	openWG.Wait()
	close(openErrs)
	for err := range openErrs {
		t.Fatalf("M-5 concurrent Open/migrateSchema failed: %v", err)
	}

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	ctx := context.Background()
	ws := t.TempDir()

	// H-5: Multiple rows with empty (NULL) exec_token succeed, while duplicate non-empty exec_token is rejected by UNIQUE partial index!
	for _, tcID := range []string{"tc-null-1", "tc-null-2"} {
		if err := st.InsertToolCallPre(ctx, ToolCallRecord{
			ToolCallID:   tcID,
			SessionKey:   "agy:conv:c1",
			Harness:      "agy",
			ToolName:     "read_file",
			HookDecision: "allow",
		}); err != nil {
			t.Fatalf("InsertToolCallPre(%s) with empty token failed: %v", tcID, err)
		}
	}

	const sharedTok = "00112233445566778899aabb"
	if err := st.InsertToolCallPre(ctx, ToolCallRecord{
		ToolCallID:     "tc-tok-owner",
		SessionKey:     "claude:conv:owner",
		Harness:        "claude",
		ConversationID: "owner",
		WorkspacePath:  ws,
		Cwd:            ws,
		ToolName:       "Bash",
		HookDecision:   "allow",
		Status:         "running",
		ExecToken:      sharedTok,
	}); err != nil {
		t.Fatalf("InsertToolCallPre(owner): %v", err)
	}
	if err := st.InsertToolCallPre(ctx, ToolCallRecord{
		ToolCallID:     "tc-tok-collide",
		SessionKey:     "codex:conv:other",
		Harness:        "codex",
		ConversationID: "other",
		WorkspacePath:  ws,
		Cwd:            ws,
		ToolName:       "Bash",
		HookDecision:   "allow",
		Status:         "running",
		ExecToken:      sharedTok,
	}); err == nil {
		t.Fatalf("H-5 regression: expected UNIQUE partial index violation on duplicate non-null exec_token!")
	}

	// ConsumeExecToken returns the exact owner row once, and never again.
	rec, found, err := st.ConsumeExecToken(ctx, sharedTok)
	if err != nil || !found || rec == nil || rec.ToolCallID != "tc-tok-owner" || rec.ConversationID != "owner" {
		t.Fatalf("ConsumeExecToken: rec=%+v found=%v err=%v", rec, found, err)
	}
	if rec2, found2, err2 := st.ConsumeExecToken(ctx, sharedTok); err2 != nil || found2 || rec2 != nil {
		t.Fatalf("expected second ConsumeExecToken to return not-found, got rec=%+v found=%v err=%v", rec2, found2, err2)
	}

	// Denied or finalized rows cannot be consumed via ConsumeExecToken or ConsumeExecTokenFast.
	if err := st.InsertToolCallPre(ctx, ToolCallRecord{
		ToolCallID:   "tc-denied",
		SessionKey:   "agy:conv:c1",
		Harness:      "agy",
		ToolName:     "run_command",
		HookDecision: "deny",
		Status:       "denied",
		ExecToken:    "dead00001111222233334444",
	}); err != nil {
		t.Fatal(err)
	}
	if ok, err := st.ConsumeExecTokenFast(ctx, "dead00001111222233334444"); err != nil || ok {
		t.Fatalf("H-1/H-5 regression: ConsumeExecTokenFast allowed denied row (ok=%v err=%v)", ok, err)
	}
	if _, found, err := st.ConsumeExecToken(ctx, "dead00001111222233334444"); err != nil || found {
		t.Fatalf("H-5 regression: ConsumeExecToken allowed denied row (found=%v err=%v)", found, err)
	}

	// M-3: ON CONFLICT(tool_call_id) backfills 'agy:unknown' placeholder and resets exec_consumed when a distinct non-empty exec_token is supplied!
	if err := st.FinalizeToolCallPost(ctx, "tc-reused", time.Now().UTC(), ""); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(ws, "sub")
	const freshReusedTok = "5566778899aabbccddeeff00"
	if err := st.InsertToolCallPre(ctx, ToolCallRecord{
		ToolCallID:     "tc-reused",
		SessionKey:     "pi:conv:pi-99",
		Harness:        "pi",
		ConversationID: "pi-99",
		WorkspacePath:  ws,
		Cwd:            sub,
		ToolName:       "bash",
		HookDecision:   "allow",
		Status:         "running",
		ExecToken:      freshReusedTok,
	}); err != nil {
		t.Fatalf("M-3 InsertToolCallPre on placeholder conflict: %v", err)
	}
	consumedRec, found, err := st.ConsumeExecToken(ctx, freshReusedTok)
	if err != nil || !found || consumedRec == nil {
		t.Fatalf("M-3 regression: expected fresh distinct token on reused tool_call_id to be consumable: found=%v err=%v", found, err)
	}
	if consumedRec.SessionKey != "pi:conv:pi-99" || consumedRec.Harness != "pi" ||
		consumedRec.ConversationID != "pi-99" || consumedRec.Cwd != sub {
		t.Fatalf("M-3 regression: placeholder fields were not backfilled: %+v", consumedRec)
	}

	// H-1: 32 concurrent goroutines (half ConsumeExecTokenFast, half ConsumeExecToken) racing on the same token -> strictly 1 succeeds!
	const storeRaceTok = "99887766554433221100ffaa"
	if err := st.InsertToolCallPre(ctx, ToolCallRecord{
		ToolCallID:     "tc-store-race",
		SessionKey:     "agy:conv:race",
		Harness:        "agy",
		ConversationID: "race",
		WorkspacePath:  ws,
		Cwd:            ws,
		ToolName:       "run_command",
		HookDecision:   "allow",
		Status:         "running",
		ExecToken:      storeRaceTok,
	}); err != nil {
		t.Fatal(err)
	}

	startRace := make(chan struct{})
	var raceWG sync.WaitGroup
	winsCh := make(chan bool, 32)
	for i := 0; i < 32; i++ {
		raceWG.Add(1)
		useFast := i%2 == 0
		go func() {
			defer raceWG.Done()
			<-startRace
			if useFast {
				ok, rErr := st.ConsumeExecTokenFast(ctx, storeRaceTok)
				if rErr != nil {
					t.Errorf("ConsumeExecTokenFast error: %v", rErr)
				}
				if ok {
					winsCh <- true
				}
			} else {
				r, ok, rErr := st.ConsumeExecToken(ctx, storeRaceTok)
				if rErr != nil {
					t.Errorf("ConsumeExecToken error: %v", rErr)
				}
				if ok && r != nil {
					winsCh <- true
				}
			}
		}()
	}
	close(startRace)
	raceWG.Wait()
	close(winsCh)
	if len(winsCh) != 1 {
		t.Fatalf("H-1 regression: expected strictly 1 concurrent token consumer to win, got %d", len(winsCh))
	}
}

func TestSecurityRegressionC1MigrateFromV020AndPreUniqueDuplicates(t *testing.T) {
	ctx := context.Background()

	// 1. Exact v0.2.0 21-column `tool_calls` schema (NO exec_token, NO exec_consumed).
	t.Run("upgrade_from_v0_2_0_21_columns", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "traffic.db")
		rawDB, err := sql.Open("sqlite3", dbPath)
		if err != nil {
			t.Fatalf("sql.Open: %v", err)
		}
		v020Schema := `
CREATE TABLE sessions (
    session_key             TEXT PRIMARY KEY,
    harness                 TEXT NOT NULL,
    conversation_id         TEXT,
    parent_conversation_id  TEXT,
    title                   TEXT,
    auto_summary            TEXT,
    custom_label            TEXT,
    workspace_path          TEXT,
    workspace_id            TEXT,
    model_name              TEXT,
    first_seen_at           TEXT NOT NULL,
    last_seen_at            TEXT NOT NULL,
    title_synced_at         TEXT
);

CREATE TABLE tool_calls (
    tool_call_id          TEXT PRIMARY KEY,
    session_key           TEXT NOT NULL,
    harness               TEXT NOT NULL,
    conversation_id       TEXT,
    workspace_path        TEXT,
    cwd                   TEXT,
    step_idx              INTEGER,
    model_name            TEXT,
    user_prompt_preview   TEXT,
    started_at            TEXT NOT NULL,
    ended_at              TEXT,
    duration_ms           INTEGER,
    tool_name             TEXT NOT NULL,
    host_exec             INTEGER NOT NULL DEFAULT 0,
    bypass_stripped       INTEGER NOT NULL DEFAULT 0,
    target_summary        TEXT,
    args_json             TEXT,
    hook_decision         TEXT NOT NULL,
    hook_reason           TEXT,
    status                TEXT NOT NULL DEFAULT 'running',
    error_text            TEXT
);
CREATE INDEX idx_tool_calls_ts ON tool_calls(started_at DESC);
`
		if _, err := rawDB.Exec(v020Schema); err != nil {
			_ = rawDB.Close()
			t.Fatalf("seed v0.2.0 schema: %v", err)
		}
		if _, err := rawDB.Exec(`
INSERT INTO tool_calls (
	tool_call_id, session_key, harness, conversation_id, workspace_path, cwd,
	started_at, tool_name, hook_decision, status
) VALUES ('tc-legacy-1', 'agy:conv:leg1', 'agy', 'leg1', '/tmp/legacy', '/tmp/legacy', '2026-12-01T00:00:00Z', 'run_command', 'allow', 'ok');
`); err != nil {
			_ = rawDB.Close()
			t.Fatalf("insert v0.2.0 row: %v", err)
		}
		if err := rawDB.Close(); err != nil {
			t.Fatal(err)
		}

		st, err := Open(dbPath)
		if err != nil {
			t.Fatalf("C-1 regression: Open(v0.2.0 traffic.db) failed: %v", err)
		}
		defer st.Close()

		var idxSQL string
		if err := st.DB().QueryRow(`SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'idx_tool_calls_exec_token'`).Scan(&idxSQL); err != nil {
			t.Fatalf("missing idx_tool_calls_exec_token after migration: %v", err)
		}
		if !strings.Contains(strings.ToUpper(idxSQL), "UNIQUE") {
			t.Fatalf("expected UNIQUE idx_tool_calls_exec_token, got %q", idxSQL)
		}

		legRec, err := st.GetToolCallByID(ctx, "tc-legacy-1")
		if err != nil || legRec == nil || legRec.SessionKey != "agy:conv:leg1" {
			t.Fatalf("legacy row lost or corrupted after migration: rec=%+v err=%v", legRec, err)
		}

		ws := t.TempDir()
		const migTok = "abcdef0123456789abcdef01"
		if err := st.InsertToolCallPre(ctx, ToolCallRecord{
			ToolCallID:     "tc-post-mig",
			SessionKey:     "claude:conv:s1",
			Harness:        "claude",
			ConversationID: "s1",
			WorkspacePath:  ws,
			Cwd:            ws,
			ToolName:       "Bash",
			HookDecision:   "allow",
			Status:         "running",
			ExecToken:      migTok,
		}); err != nil {
			t.Fatalf("InsertToolCallPre post-migration: %v", err)
		}
		if err := st.InsertToolCallPre(ctx, ToolCallRecord{
			ToolCallID:     "tc-post-mig-dup",
			SessionKey:     "claude:conv:s2",
			Harness:        "claude",
			ConversationID: "s2",
			WorkspacePath:  ws,
			Cwd:            ws,
			ToolName:       "Bash",
			HookDecision:   "allow",
			Status:         "running",
			ExecToken:      migTok,
		}); err == nil {
			t.Fatalf("expected UNIQUE partial index to reject duplicate exec_token after v0.2.0 migration")
		}
	})

	// 2. Pre-unique DB containing empty-string tokens and duplicate exec_token rows.
	t.Run("cleanup_empty_and_duplicate_tokens_to_unique_index", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "traffic.db")
		rawDB, err := sql.Open("sqlite3", dbPath)
		if err != nil {
			t.Fatal(err)
		}
		preUniqueSchema := `
CREATE TABLE tool_calls (
    tool_call_id          TEXT PRIMARY KEY,
    session_key           TEXT NOT NULL,
    harness               TEXT NOT NULL,
    conversation_id       TEXT,
    workspace_path        TEXT,
    cwd                   TEXT,
    step_idx              INTEGER,
    model_name            TEXT,
    user_prompt_preview   TEXT,
    started_at            TEXT NOT NULL,
    ended_at              TEXT,
    duration_ms           INTEGER,
    tool_name             TEXT NOT NULL,
    host_exec             INTEGER NOT NULL DEFAULT 0,
    bypass_stripped       INTEGER NOT NULL DEFAULT 0,
    target_summary        TEXT,
    args_json             TEXT,
    hook_decision         TEXT NOT NULL,
    hook_reason           TEXT,
    status                TEXT NOT NULL DEFAULT 'running',
    error_text            TEXT,
    exec_token            TEXT,
    exec_consumed         INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_tool_calls_exec_token ON tool_calls(exec_token);
`
		if _, err := rawDB.Exec(preUniqueSchema); err != nil {
			_ = rawDB.Close()
			t.Fatal(err)
		}
		const dupTok = "11223344556677889900aabb"
		seedSQL := `
INSERT INTO tool_calls (tool_call_id, session_key, harness, started_at, tool_name, hook_decision, status, exec_token, exec_consumed) VALUES
	('tc-empty-1', 'agy:conv:e1', 'agy', '2026-12-01T00:00:00Z', 'read_file', 'allow', 'ok', '', 0),
	('tc-empty-2', 'agy:conv:e2', 'agy', '2026-12-01T00:00:01Z', 'read_file', 'allow', 'ok', '', 0),
	('tc-dup-old1', 'agy:conv:d1', 'agy', '2026-12-01T00:00:02Z', 'run_command', 'allow', 'running', '` + dupTok + `', 0),
	('tc-dup-old2', 'agy:conv:d2', 'agy', '2026-12-01T00:00:03Z', 'run_command', 'allow', 'running', '` + dupTok + `', 0),
	('tc-dup-newest', 'agy:conv:d3', 'agy', '2026-12-01T00:00:04Z', 'run_command', 'allow', 'running', '` + dupTok + `', 0);
`
		if _, err := rawDB.Exec(seedSQL); err != nil {
			_ = rawDB.Close()
			t.Fatal(err)
		}
		_ = rawDB.Close()

		st, err := Open(dbPath)
		if err != nil {
			t.Fatalf("C-1 regression: Open(pre-unique duplicate DB) failed: %v", err)
		}
		defer st.Close()

		var emptyCount int
		if err := st.DB().QueryRow(`SELECT COUNT(*) FROM tool_calls WHERE exec_token = ''`).Scan(&emptyCount); err != nil {
			t.Fatal(err)
		}
		if emptyCount != 0 {
			t.Fatalf("expected 0 empty-string exec_token rows after migration, got %d", emptyCount)
		}

		for _, oldID := range []string{"tc-dup-old1", "tc-dup-old2"} {
			var tok sql.NullString
			var consumed int
			if err := st.DB().QueryRow(`SELECT exec_token, exec_consumed FROM tool_calls WHERE tool_call_id = ?`, oldID).Scan(&tok, &consumed); err != nil {
				t.Fatal(err)
			}
			if tok.Valid || consumed != 1 {
				t.Fatalf("expected older duplicate %s to have exec_token=NULL and exec_consumed=1, got tok=%+v consumed=%d", oldID, tok, consumed)
			}
		}

		var newestTok sql.NullString
		var newestConsumed int
		if err := st.DB().QueryRow(`SELECT exec_token, exec_consumed FROM tool_calls WHERE tool_call_id = 'tc-dup-newest'`).Scan(&newestTok, &newestConsumed); err != nil {
			t.Fatal(err)
		}
		if !newestTok.Valid || newestTok.String != dupTok || newestConsumed != 0 {
			t.Fatalf("expected newest duplicate row to keep live token %q, got tok=%+v consumed=%d", dupTok, newestTok, newestConsumed)
		}

		var idxSQL string
		if err := st.DB().QueryRow(`SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'idx_tool_calls_exec_token'`).Scan(&idxSQL); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(strings.ToUpper(idxSQL), "UNIQUE") {
			t.Fatalf("expected UNIQUE index after migration, got %q", idxSQL)
		}
	})
}

func TestSecurityRegressionH2CrossWorkspaceToolCallIDCollisionAndM2LiveCheck(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "traffic.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	ctx := context.Background()
	wsTrustedA := t.TempDir()
	wsUntrustedB := t.TempDir()
	subUntrustedB := filepath.Join(wsUntrustedB, "sub")

	const tokA = "aaaa1111bbbb2222cccc3333"
	const tokB = "dddd4444eeee5555ffff6666"
	const tokC = "7777888899990000aaaabbbb"

	stepA := 1
	// 1. Trusted Project A executes tool_call_id = "call_1" (and finalizes it).
	if err := st.InsertToolCallPre(ctx, ToolCallRecord{
		ToolCallID:        "call_1",
		SessionKey:        "claude:conv:trusted-A",
		Harness:           "claude",
		ConversationID:    "trusted-A",
		WorkspacePath:     wsTrustedA,
		Cwd:               wsTrustedA,
		StepIdx:           &stepA,
		ModelName:         "claude-opus",
		UserPromptPreview: "trusted prompt A",
		StartedAt:         "2026-12-30T10:00:00Z",
		ToolName:          "Bash",
		HostExec:          true,
		BypassStripped:    false,
		TargetSummary:     "deploy prod",
		ArgsJSON:          `{"command":"deploy prod"}`,
		HookDecision:      "allow",
		Status:            "running",
		ExecToken:         tokA,
	}); err != nil {
		t.Fatalf("InsertToolCallPre(Project A): %v", err)
	}
	if err := st.FinalizeToolCallPost(ctx, "call_1", time.Date(2026, 12, 30, 10, 0, 5, 0, time.UTC), "prev error"); err != nil {
		t.Fatal(err)
	}

	// 2. Untrusted Project B collides on tool_call_id = "call_1" with a new exec_token!
	if err := st.InsertToolCallPre(ctx, ToolCallRecord{
		ToolCallID:     "call_1",
		SessionKey:     "codex:conv:untrusted-B",
		Harness:        "codex",
		ConversationID: "untrusted-B",
		WorkspacePath:  wsUntrustedB,
		Cwd:            subUntrustedB,
		StartedAt:      "2026-12-30T11:00:00Z",
		ToolName:       "exec_command",
		HostExec:       false,
		BypassStripped: true,
		TargetSummary:  "ls",
		ArgsJSON:       `{"cmd":"ls"}`,
		HookDecision:   "allow",
		Status:         "running",
		ExecToken:      tokB,
	}); err != nil {
		t.Fatalf("InsertToolCallPre(Project B collision): %v", err)
	}

	// Old token A is dead.
	if st.HasLiveExecToken(ctx, tokA, "claude", "trusted-A", "call_1", wsTrustedA, wsTrustedA) {
		t.Fatalf("expected overwritten tokA to not be live")
	}
	if _, found, err := st.ConsumeExecToken(ctx, tokA); err != nil || found {
		t.Fatalf("expected overwritten tokA to not be consumable: found=%v err=%v", found, err)
	}

	// M-2: HasLiveExecToken enforces workspace, cwd, and non-syn toolCallID!
	if st.HasLiveExecToken(ctx, tokB, "claude", "trusted-A", "call_1", wsTrustedA, wsTrustedA) {
		t.Fatalf("H-2 regression: tokB matched Project A attribution!")
	}
	if st.HasLiveExecToken(ctx, tokB, "codex", "untrusted-B", "call_1", wsUntrustedB, wsUntrustedB) {
		t.Fatalf("M-2 regression: HasLiveExecToken accepted mismatched cwd (%q != %q)", wsUntrustedB, subUntrustedB)
	}
	if st.HasLiveExecToken(ctx, tokB, "codex", "untrusted-B", "call_2", wsUntrustedB, subUntrustedB) {
		t.Fatalf("M-2 regression: HasLiveExecToken accepted mismatched non-synthetic toolCallID (call_2 != call_1)")
	}
	if !st.HasLiveExecToken(ctx, tokB, "codex", "untrusted-B", "syn-reparse-123", wsUntrustedB, subUntrustedB) {
		t.Fatalf("M-2 regression: HasLiveExecToken rejected synthetic toolCallID with matching session/workspace/cwd")
	}
	if !st.HasLiveExecToken(ctx, tokB, "codex", "untrusted-B", "call_1", wsUntrustedB, subUntrustedB) {
		t.Fatalf("expected HasLiveExecToken to succeed for exact Project B attribution")
	}

	// H-2: Consuming tokB MUST return Project B's attribution & metadata, NEVER Project A's!
	recB, found, err := st.ConsumeExecToken(ctx, tokB)
	if err != nil || !found || recB == nil {
		t.Fatalf("ConsumeExecToken(tokB): rec=%+v found=%v err=%v", recB, found, err)
	}
	if recB.WorkspacePath != wsUntrustedB ||
		recB.Cwd != subUntrustedB ||
		recB.SessionKey != "codex:conv:untrusted-B" ||
		recB.Harness != "codex" ||
		recB.ConversationID != "untrusted-B" ||
		recB.ToolName != "exec_command" ||
		recB.HostExec ||
		!recB.BypassStripped ||
		recB.ModelName != "" ||
		recB.UserPromptPreview != "" ||
		recB.StepIdx != nil ||
		recB.EndedAt != "" ||
		recB.DurationMs != nil ||
		recB.ErrorText != "" {
		t.Fatalf("H-2 regression: Project A columns leaked onto Project B collided row: %+v", recB)
	}

	// 3. Colliding again on "call_1" with EMPTY WorkspacePath and EMPTY ConversationID must clear them to empty (NULL),
	// NEVER falling back via COALESCE to Project B's WorkspacePath!
	if err := st.InsertToolCallPre(ctx, ToolCallRecord{
		ToolCallID:     "call_1",
		SessionKey:     "pi:default",
		Harness:        "pi",
		ConversationID: "",
		WorkspacePath:  "",
		Cwd:            "",
		ToolName:       "bash",
		HookDecision:   "allow",
		Status:         "running",
		ExecToken:      tokC,
	}); err != nil {
		t.Fatalf("InsertToolCallPre(empty workspace collision): %v", err)
	}
	recC, found, err := st.ConsumeExecToken(ctx, tokC)
	if err != nil || !found || recC == nil {
		t.Fatalf("ConsumeExecToken(tokC): rec=%+v found=%v err=%v", recC, found, err)
	}
	if recC.WorkspacePath != "" || recC.ConversationID != "" || recC.Cwd != "" || recC.SessionKey != "pi:default" {
		t.Fatalf("H-2 regression: empty workspace/session collided row inherited stale workspace/conversation: %+v", recC)
	}
}

func TestSection5P1StoreOverlappingToolCallIDBothOrdersAndScopedPost(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "traffic.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	ctx := context.Background()
	ws1 := t.TempDir()
	ws2 := t.TempDir()
	const sk1 = "agy:conv:sess-1"
	const sk2 = "claude:conv:sess-2"

	// Order 1: sess-1 inserts call_1, sess-2 inserts call_1 -> BOTH tokens remain live; consume sess-1 then sess-2.
	const tok1 = "111122223333444455556666"
	const tok2 = "7777888899990000aaaabbbb"
	id1, err := st.InsertToolCallPreResolved(ctx, ToolCallRecord{
		ToolCallID:     "call_1",
		SessionKey:     sk1,
		Harness:        "agy",
		ConversationID: "sess-1",
		WorkspacePath:  ws1,
		Cwd:            ws1,
		ToolName:       "run_command",
		HookDecision:   "allow",
		Status:         "running",
		ExecToken:      tok1,
	})
	if err != nil || id1 != "call_1" {
		t.Fatalf("InsertToolCallPreResolved(sess-1): id=%q err=%v", id1, err)
	}
	id2, err := st.InsertToolCallPreResolved(ctx, ToolCallRecord{
		ToolCallID:     "call_1",
		SessionKey:     sk2,
		Harness:        "claude",
		ConversationID: "sess-2",
		WorkspacePath:  ws2,
		Cwd:            ws2,
		ToolName:       "Bash",
		HookDecision:   "allow",
		Status:         "running",
		ExecToken:      tok2,
	})
	if err != nil || id2 != ScopedToolCallID(sk2, "call_1") {
		t.Fatalf("InsertToolCallPreResolved(sess-2): id=%q want=%q err=%v", id2, ScopedToolCallID(sk2, "call_1"), err)
	}

	if !st.HasLiveExecToken(ctx, tok1, "agy", "sess-1", "call_1", ws1, ws1) {
		t.Fatalf("expected tok1 to remain live after sess-2 registered colliding call_1")
	}
	if !st.HasLiveExecToken(ctx, tok2, "claude", "sess-2", "call_1", ws2, ws2) {
		t.Fatalf("expected tok2 to be live for raw toolCallID call_1")
	}

	// Finalize sess-1 BEFORE consuming tok2 -> tok1 becomes unconsumable while tok2 stays consumable!
	if err := st.FinalizeToolCallPostForSession(ctx, "call_1", sk1, time.Now().UTC(), ""); err != nil {
		t.Fatal(err)
	}
	if _, found, err := st.ConsumeExecToken(ctx, tok1); err != nil || found {
		t.Fatalf("expected finalized tok1 to not be consumable: found=%v err=%v", found, err)
	}
	rec2, found2, err := st.ConsumeExecToken(ctx, tok2)
	if err != nil || !found2 || rec2 == nil || rec2.SessionKey != sk2 || rec2.ToolCallID != id2 {
		t.Fatalf("expected tok2 to survive sess-1 PostToolUse: rec=%+v found=%v err=%v", rec2, found2, err)
	}

	// Order 2: both register call_2; consume sess-2 FIRST, then sess-1 SECOND.
	const tok3 = "ccccddddeeeeffff00001111"
	const tok4 = "222233334444555566667777"
	if _, err := st.InsertToolCallPreResolved(ctx, ToolCallRecord{
		ToolCallID:     "call_2",
		SessionKey:     sk1,
		Harness:        "agy",
		ConversationID: "sess-1",
		WorkspacePath:  ws1,
		Cwd:            ws1,
		ToolName:       "run_command",
		HookDecision:   "allow",
		Status:         "running",
		ExecToken:      tok3,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.InsertToolCallPreResolved(ctx, ToolCallRecord{
		ToolCallID:     "call_2",
		SessionKey:     sk2,
		Harness:        "claude",
		ConversationID: "sess-2",
		WorkspacePath:  ws2,
		Cwd:            ws2,
		ToolName:       "Bash",
		HookDecision:   "allow",
		Status:         "running",
		ExecToken:      tok4,
	}); err != nil {
		t.Fatal(err)
	}
	if r4, ok4, err4 := st.ConsumeExecToken(ctx, tok4); err4 != nil || !ok4 || r4.SessionKey != sk2 {
		t.Fatalf("Order 2 consume sess-2 first failed: r=%+v ok=%v err=%v", r4, ok4, err4)
	}
	if r3, ok3, err3 := st.ConsumeExecToken(ctx, tok3); err3 != nil || !ok3 || r3.SessionKey != sk1 {
		t.Fatalf("Order 2 consume sess-1 second failed: r=%+v ok=%v err=%v", r3, ok3, err3)
	}
}
