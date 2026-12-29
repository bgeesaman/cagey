package store

import (
	"context"
	"path/filepath"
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
