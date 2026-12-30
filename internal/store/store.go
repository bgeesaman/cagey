package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/bgeesaman/cagey/internal/paths"
	_ "github.com/bgeesaman/cagey/internal/sqlite"
)

type Store struct {
	db     *sql.DB
	dbPath string
}

const schemaSQL = `
CREATE TABLE IF NOT EXISTS sessions (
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

CREATE TABLE IF NOT EXISTS tool_calls (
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

CREATE INDEX IF NOT EXISTS idx_tool_calls_ts ON tool_calls(started_at DESC);
CREATE INDEX IF NOT EXISTS idx_tool_calls_session ON tool_calls(session_key, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_tool_calls_conv ON tool_calls(conversation_id, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_tool_calls_name ON tool_calls(tool_name, started_at DESC);

CREATE TABLE IF NOT EXISTS requests (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp             TEXT NOT NULL,
    session_key           TEXT NOT NULL,
    tool_call_id          TEXT,
    harness               TEXT NOT NULL,
    conversation_id       TEXT,
    workspace_path        TEXT,
    pid                   INTEGER,
    ppid                  INTEGER,
    exe_path              TEXT,
    argv_json             TEXT,
    cwd                   TEXT,
    scheme                TEXT NOT NULL,
    method                TEXT NOT NULL,
    host                  TEXT NOT NULL,
    port                  INTEGER NOT NULL,
    path                  TEXT NOT NULL,
    req_headers_json      TEXT,
    req_body              TEXT,
    req_size_bytes        INTEGER NOT NULL DEFAULT 0,
    req_body_truncated    INTEGER NOT NULL DEFAULT 0,
    req_body_omitted      TEXT,
    credential_hashes     TEXT NOT NULL DEFAULT '[]',
    credential_binding    TEXT,
    decision              TEXT NOT NULL,
    decision_source       TEXT NOT NULL,
    matched_rule_id       TEXT,
    status_code           INTEGER,
    resp_headers_json     TEXT,
    resp_body             TEXT,
    resp_size_bytes       INTEGER NOT NULL DEFAULT 0,
    resp_body_truncated   INTEGER NOT NULL DEFAULT 0,
    resp_body_omitted     TEXT,
    duration_ms           INTEGER NOT NULL DEFAULT 0,
    error_text            TEXT
);

CREATE INDEX IF NOT EXISTS idx_requests_ts ON requests(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_requests_session ON requests(session_key, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_requests_conv ON requests(conversation_id, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_requests_tool_call ON requests(tool_call_id, timestamp ASC);
CREATE INDEX IF NOT EXISTS idx_requests_host ON requests(host, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_requests_decision ON requests(decision, timestamp DESC);

CREATE TABLE IF NOT EXISTS ssh_events (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp             TEXT NOT NULL,
    session_key           TEXT NOT NULL,
    tool_call_id          TEXT,
    harness               TEXT NOT NULL,
    conversation_id       TEXT,
    workspace_path        TEXT,
    kind                  TEXT NOT NULL,
    key_fingerprint       TEXT,
    namespace             TEXT,
    remote_host           TEXT,
    remote_port           INTEGER,
    decision              TEXT NOT NULL,
    reason                TEXT,
    duration_ms           INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_ssh_events_ts ON ssh_events(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_ssh_events_session ON ssh_events(session_key, timestamp DESC);

CREATE TABLE IF NOT EXISTS security_alerts (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp             TEXT NOT NULL,
    severity              TEXT NOT NULL,
    kind                  TEXT NOT NULL,
    session_key           TEXT NOT NULL,
    tool_call_id          TEXT,
    harness               TEXT NOT NULL,
    conversation_id       TEXT,
    workspace_path        TEXT,
    binding_id            TEXT,
    target_host           TEXT,
    summary               TEXT NOT NULL,
    detail_json           TEXT
);

CREATE INDEX IF NOT EXISTS idx_security_alerts_ts ON security_alerts(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_security_alerts_session ON security_alerts(session_key, timestamp DESC);

CREATE TABLE IF NOT EXISTS rule_proposals (
    id                TEXT PRIMARY KEY,
    created_at        TEXT NOT NULL,
    status            TEXT NOT NULL DEFAULT 'pending',
    proposed_by       TEXT NOT NULL,
    rationale         TEXT NOT NULL,
    rule_yaml         TEXT NOT NULL,
    reviewed_at       TEXT,
    proposal_kind     TEXT NOT NULL DEFAULT 'add',
    target_rule_id    TEXT NOT NULL DEFAULT '',
    workspace_path    TEXT
);
`

func isSQLiteBusyErr(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "database is locked") ||
		strings.Contains(low, "database table is locked") ||
		strings.Contains(low, "database schema is locked")
}

func retryOnSQLiteBusy(fn func() error) error {
	var err error
	for attempt := 0; attempt < 40; attempt++ {
		err = fn()
		if !isSQLiteBusyErr(err) {
			return err
		}
		time.Sleep(25 * time.Millisecond)
	}
	return err
}

func Open(dbPath string) (*Store, error) {
	dsn := fmt.Sprintf("file:%s?_busy_timeout=5000&_journal_mode=WAL&_synchronous=NORMAL&_foreign_keys=on", dbPath)
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %s: %w", dbPath, err)
	}
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(2)

	for _, pragma := range []string{
		"PRAGMA busy_timeout=5000;",
		"PRAGMA journal_mode=WAL;",
		"PRAGMA synchronous=NORMAL;",
		"PRAGMA foreign_keys=ON;",
	} {
		p := pragma
		if err := retryOnSQLiteBusy(func() error {
			_, execErr := db.Exec(p)
			return execErr
		}); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("exec %s: %w", pragma, err)
		}
	}

	if err := os.Chmod(dbPath, 0o600); err != nil && !os.IsNotExist(err) {
		_ = db.Close()
		return nil, fmt.Errorf("chmod 0600 %s: %w", dbPath, err)
	}

	if err := retryOnSQLiteBusy(func() error {
		_, execErr := db.Exec(schemaSQL)
		return execErr
	}); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init schema: %w", err)
	}
	if err := retryOnSQLiteBusy(func() error {
		return migrateSchema(db)
	}); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate schema: %w", err)
	}
	_ = os.Chmod(dbPath, 0o600)

	return &Store{db: db, dbPath: dbPath}, nil
}

func isDuplicateColumnErr(err error) bool {
	return err != nil && strings.Contains(strings.ToLower(err.Error()), "duplicate column name")
}

func migrateSchema(db *sql.DB) error {
	cols := make(map[string]bool)
	rows, err := db.Query(`PRAGMA table_info(tool_calls);`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull int
		var dflt sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			rows.Close()
			return err
		}
		cols[name] = true
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	if !cols["exec_token"] {
		if _, err := db.Exec(`ALTER TABLE tool_calls ADD COLUMN exec_token TEXT;`); err != nil && !isDuplicateColumnErr(err) {
			return err
		}
	}
	if !cols["exec_consumed"] {
		if _, err := db.Exec(`ALTER TABLE tool_calls ADD COLUMN exec_consumed INTEGER NOT NULL DEFAULT 0;`); err != nil && !isDuplicateColumnErr(err) {
			return err
		}
	}
	var idxSQL sql.NullString
	if err := db.QueryRow(`SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'idx_tool_calls_exec_token'`).Scan(&idxSQL); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if !idxSQL.Valid || !strings.Contains(strings.ToUpper(idxSQL.String), "UNIQUE") {
		if _, err := db.Exec(`UPDATE tool_calls SET exec_token = NULL WHERE exec_token = '';`); err != nil {
			return err
		}
		if _, err := db.Exec(`
UPDATE tool_calls
SET exec_consumed = 1, exec_token = NULL
WHERE exec_token IS NOT NULL
  AND rowid NOT IN (
      SELECT MAX(rowid) FROM tool_calls WHERE exec_token IS NOT NULL GROUP BY exec_token
  );`); err != nil {
			return err
		}
		if _, err := db.Exec(`DROP INDEX IF EXISTS idx_tool_calls_exec_token;`); err != nil {
			return err
		}
		if _, err := db.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_tool_calls_exec_token ON tool_calls(exec_token) WHERE exec_token IS NOT NULL;`); err != nil {
			return err
		}
	}
	return nil
}

func OpenReadOnly(dbPath string) (*Store, error) {
	if _, err := os.Stat(dbPath); err != nil {
		return nil, err
	}
	dsn := fmt.Sprintf("file:%s?mode=ro&_busy_timeout=5000&_query_only=1", dbPath)
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		return nil, fmt.Errorf("open read-only sqlite %s: %w", dbPath, err)
	}
	db.SetMaxOpenConns(4)
	return &Store{db: db, dbPath: dbPath}, nil
}

func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Store) DB() *sql.DB { return s.db }

func extractConvFromSessionKey(sk string) string {
	if _, after, ok := strings.Cut(sk, ":conv:"); ok && after != "" {
		return after
	}
	return sk
}

func ComputeDisplayName(customLabel, title, autoSummary, conversationID, sessionKey string) string {
	if v := strings.TrimSpace(customLabel); v != "" {
		return v
	}
	if v := strings.TrimSpace(title); v != "" {
		return v
	}
	if v := strings.TrimSpace(autoSummary); v != "" {
		return v
	}
	if v := strings.TrimSpace(conversationID); v != "" {
		if len(v) > 8 {
			return v[:8]
		}
		return v
	}
	return sessionKey
}

type SessionUpsert struct {
	SessionKey           string
	Harness              string
	ConversationID       string
	ParentConversationID string
	Title                string
	AutoSummary          string
	WorkspacePath        string
	ModelName            string
	SeenAt               time.Time
}

func (s *Store) UpsertSession(ctx context.Context, in SessionUpsert) error {
	if in.SessionKey == "" {
		return nil
	}
	if in.Harness == "" {
		in.Harness = "agy"
	}
	if in.SeenAt.IsZero() {
		in.SeenAt = time.Now().UTC()
	}
	ts := in.SeenAt.UTC().Format(time.RFC3339Nano)
	var wsID, wsCanon string
	if in.WorkspacePath != "" {
		wsID, wsCanon = paths.WorkspaceID(in.WorkspacePath)
	}

	_, err := s.db.ExecContext(ctx, `
INSERT INTO sessions (
	session_key, harness, conversation_id, parent_conversation_id,
	title, auto_summary, workspace_path, workspace_id, model_name, first_seen_at, last_seen_at
) VALUES (?, ?, NULLIF(?, ''), NULLIF(?, ''), NULLIF(?, ''), NULLIF(?, ''), NULLIF(?, ''), NULLIF(?, ''), NULLIF(?, ''), ?, ?)
ON CONFLICT(session_key) DO UPDATE SET
	conversation_id        = COALESCE(NULLIF(excluded.conversation_id, ''), sessions.conversation_id),
	parent_conversation_id = COALESCE(NULLIF(excluded.parent_conversation_id, ''), sessions.parent_conversation_id),
	title                  = COALESCE(NULLIF(excluded.title, ''), sessions.title),
	auto_summary           = COALESCE(NULLIF(excluded.auto_summary, ''), sessions.auto_summary),
	workspace_path         = COALESCE(NULLIF(excluded.workspace_path, ''), sessions.workspace_path),
	workspace_id           = COALESCE(NULLIF(excluded.workspace_id, ''), sessions.workspace_id),
	model_name             = COALESCE(NULLIF(excluded.model_name, ''), sessions.model_name),
	last_seen_at           = excluded.last_seen_at
`,
		in.SessionKey, in.Harness, in.ConversationID, in.ParentConversationID,
		in.Title, in.AutoSummary, wsCanon, wsID, in.ModelName, ts, ts,
	)
	return err
}

// UpdateExistingConversationMetadata updates title, auto_summary, and parent_conversation_id
// ONLY on sessions that already exist in traffic.db (never inserting 0-entry historical sessions!).
func (s *Store) UpdateExistingConversationMetadata(ctx context.Context, conversationID, title, autoSummary, parentConvID string) error {
	if conversationID == "" {
		return nil
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.ExecContext(ctx, `
UPDATE sessions
SET title = CASE WHEN ? != '' THEN ? ELSE title END,
    auto_summary = CASE WHEN ? != '' THEN ? ELSE auto_summary END,
    parent_conversation_id = CASE WHEN ? != '' THEN ? ELSE parent_conversation_id END,
    title_synced_at = ?
WHERE conversation_id = ?
`, title, title, autoSummary, autoSummary, parentConvID, parentConvID, now, conversationID)
	return err
}

// UpdateExistingSessionByKey updates title, auto_summary, parent_conversation_id, and model_name
// on an existing session row by session_key (used by omp/pi JSONL sync and PostToolUse title updates).
func (s *Store) UpdateExistingSessionByKey(ctx context.Context, sessionKey, title, autoSummary, parentConvID, modelName string) error {
	if strings.TrimSpace(sessionKey) == "" {
		return nil
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.ExecContext(ctx, `
UPDATE sessions
SET title = CASE WHEN ? != '' THEN ? ELSE title END,
    auto_summary = CASE WHEN ? != '' THEN ? ELSE auto_summary END,
    parent_conversation_id = CASE WHEN ? != '' THEN ? ELSE parent_conversation_id END,
    model_name = CASE WHEN ? != '' THEN ? ELSE model_name END,
    title_synced_at = ?
WHERE session_key = ?
`, title, title, autoSummary, autoSummary, parentConvID, parentConvID, modelName, modelName, now, sessionKey)
	return err
}

func (s *Store) SetSessionCustomLabel(ctx context.Context, keyOrConvID, label string) (int64, error) {
	res, err := s.db.ExecContext(ctx, `
UPDATE sessions
SET custom_label = NULLIF(?, '')
WHERE session_key = ? OR conversation_id = ?
`, strings.TrimSpace(label), keyOrConvID, keyOrConvID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *Store) GetSessionDisplayName(ctx context.Context, sessionKey, conversationID string) string {
	var customLabel, title, autoSummary, convID, sKey sql.NullString
	err := s.db.QueryRowContext(ctx, `
SELECT custom_label, title, auto_summary, conversation_id, session_key
FROM sessions
WHERE session_key = ? OR (? != '' AND conversation_id = ?)
ORDER BY last_seen_at DESC
LIMIT 1
`, sessionKey, conversationID, conversationID).Scan(&customLabel, &title, &autoSummary, &convID, &sKey)
	if err != nil {
		return ComputeDisplayName("", "", "", conversationID, sessionKey)
	}
	k := sKey.String
	if k == "" {
		k = sessionKey
	}
	c := convID.String
	if c == "" {
		c = conversationID
	}
	return ComputeDisplayName(customLabel.String, title.String, autoSummary.String, c, k)
}

type SessionSummary struct {
	SessionKey           string   `json:"sessionKey"`
	DisplayName          string   `json:"displayName"`
	Harness              string   `json:"harness"`
	ConversationID       string   `json:"conversationId,omitempty"`
	ParentConversationID string   `json:"parentConversationId,omitempty"`
	Title                string   `json:"title,omitempty"`
	AutoSummary          string   `json:"autoSummary,omitempty"`
	CustomLabel          string   `json:"customLabel,omitempty"`
	WorkspacePath        string   `json:"workspacePath,omitempty"`
	WorkspaceID          string   `json:"workspaceId,omitempty"`
	ModelName            string   `json:"modelName,omitempty"`
	FirstSeenAt          string   `json:"firstSeenAt"`
	LastSeenAt           string   `json:"lastSeenAt"`
	TitleSyncedAt        string   `json:"titleSyncedAt,omitempty"`
	ToolCallCount        int      `json:"toolCallCount"`
	HostExecCount        int      `json:"hostExecCount"`
	RequestCount         int      `json:"requestCount"`
	AllowedCount         int      `json:"allowedCount"`
	DeniedCount          int      `json:"deniedCount"`
	AlertCount           int      `json:"alertCount"`
	SSHEventCount        int      `json:"sshEventCount"`
	DistinctHosts        []string `json:"distinctHosts"`
	DistinctCredHashes   []string `json:"distinctCredentialHashes"`
}

type ListSessionsFilter struct {
	Limit         int
	Harness       string
	WorkspacePath string
	Query         string
}

func (s *Store) ListSessions(ctx context.Context, f ListSessionsFilter) ([]SessionSummary, error) {
	if f.Limit <= 0 {
		f.Limit = 50
	}
	var conds []string
	var args []any
	if f.Harness != "" {
		conds = append(conds, "harness = ?")
		args = append(args, f.Harness)
	}
	if f.WorkspacePath != "" {
		conds = append(conds, "workspace_path = ?")
		args = append(args, paths.RealPathClean(f.WorkspacePath))
	}
	if f.Query != "" {
		like := "%" + f.Query + "%"
		conds = append(conds, "(session_key LIKE ? OR conversation_id LIKE ? OR title LIKE ? OR auto_summary LIKE ? OR custom_label LIKE ? OR workspace_path LIKE ?)")
		args = append(args, like, like, like, like, like, like)
	}
	where := ""
	if len(conds) > 0 {
		where = "WHERE " + strings.Join(conds, " AND ")
	}
	args = append(args, f.Limit)

	rows, err := s.db.QueryContext(ctx, fmt.Sprintf(`
SELECT session_key, harness, conversation_id, parent_conversation_id,
       title, auto_summary, custom_label, workspace_path, workspace_id, model_name,
       first_seen_at, last_seen_at, title_synced_at
FROM sessions
%s
ORDER BY last_seen_at DESC
LIMIT ?
`, where), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []SessionSummary
	for rows.Next() {
		var sm SessionSummary
		var convID, parentID, title, autoSum, customLbl, ws, wsID, model, synced sql.NullString
		if err := rows.Scan(
			&sm.SessionKey, &sm.Harness, &convID, &parentID,
			&title, &autoSum, &customLbl, &ws, &wsID, &model,
			&sm.FirstSeenAt, &sm.LastSeenAt, &synced,
		); err != nil {
			return nil, err
		}
		sm.ConversationID = convID.String
		sm.ParentConversationID = parentID.String
		sm.Title = title.String
		sm.AutoSummary = autoSum.String
		sm.CustomLabel = customLbl.String
		sm.WorkspacePath = ws.String
		sm.WorkspaceID = wsID.String
		sm.ModelName = model.String
		sm.TitleSyncedAt = synced.String
		sm.DisplayName = ComputeDisplayName(sm.CustomLabel, sm.Title, sm.AutoSummary, sm.ConversationID, sm.SessionKey)
		out = append(out, sm)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	for i := range out {
		sk := out[i].SessionKey
		_ = s.db.QueryRowContext(ctx, `
SELECT COUNT(*), COALESCE(SUM(CASE WHEN host_exec = 1 THEN 1 ELSE 0 END), 0)
FROM tool_calls WHERE session_key = ?
`, sk).Scan(&out[i].ToolCallCount, &out[i].HostExecCount)

		_ = s.db.QueryRowContext(ctx, `
SELECT COUNT(*),
       COALESCE(SUM(CASE WHEN decision IN ('allow', 'passthrough') THEN 1 ELSE 0 END), 0),
       COALESCE(SUM(CASE WHEN decision = 'deny' THEN 1 ELSE 0 END), 0)
FROM requests WHERE session_key = ?
`, sk).Scan(&out[i].RequestCount, &out[i].AllowedCount, &out[i].DeniedCount)

		_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_alerts WHERE session_key = ?`, sk).Scan(&out[i].AlertCount)
		_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM ssh_events WHERE session_key = ?`, sk).Scan(&out[i].SSHEventCount)

		hostRows, err := s.db.QueryContext(ctx, `SELECT DISTINCT host FROM requests WHERE session_key = ? ORDER BY host ASC`, sk)
		if err == nil {
			for hostRows.Next() {
				var h string
				if hostRows.Scan(&h) == nil && h != "" {
					out[i].DistinctHosts = append(out[i].DistinctHosts, h)
				}
			}
			hostRows.Close()
		}
		if out[i].DistinctHosts == nil {
			out[i].DistinctHosts = []string{}
		}

		credSet := make(map[string]struct{})
		credRows, err := s.db.QueryContext(ctx, `SELECT credential_hashes FROM requests WHERE session_key = ? AND credential_hashes != '[]'`, sk)
		if err == nil {
			for credRows.Next() {
				var raw string
				if credRows.Scan(&raw) == nil {
					var arr []string
					if json.Unmarshal([]byte(raw), &arr) == nil {
						for _, c := range arr {
							if c != "" {
								credSet[c] = struct{}{}
							}
						}
					}
				}
			}
			credRows.Close()
		}
		out[i].DistinctCredHashes = make([]string, 0, len(credSet))
		for c := range credSet {
			out[i].DistinctCredHashes = append(out[i].DistinctCredHashes, c)
		}
		sort.Strings(out[i].DistinctCredHashes)
	}
	return out, nil
}

type ToolCallRecord struct {
	ToolCallID        string `json:"toolCallId"`
	SessionKey        string `json:"sessionKey"`
	Harness           string `json:"harness"`
	ConversationID    string `json:"conversationId,omitempty"`
	SessionTitle      string `json:"sessionTitle,omitempty"`
	WorkspacePath     string `json:"workspacePath,omitempty"`
	Cwd               string `json:"cwd,omitempty"`
	StepIdx           *int   `json:"stepIdx,omitempty"`
	ModelName         string `json:"modelName,omitempty"`
	UserPromptPreview string `json:"userPromptPreview,omitempty"`
	StartedAt         string `json:"startedAt"`
	EndedAt           string `json:"endedAt,omitempty"`
	DurationMs        *int64 `json:"durationMs,omitempty"`
	ToolName          string `json:"toolName"`
	HostExec          bool   `json:"hostExec"`
	BypassStripped    bool   `json:"bypassStripped"`
	TargetSummary     string `json:"targetSummary,omitempty"`
	ArgsJSON          string `json:"argsJson,omitempty"`
	HookDecision      string `json:"hookDecision"`
	HookReason        string `json:"hookReason,omitempty"`
	Status            string `json:"status"`
	ErrorText         string `json:"errorText,omitempty"`
	ExecToken         string `json:"execToken,omitempty"`
}

// ScopedToolCallID derives a deterministic session-scoped tool_call_id suffix (`<raw>@<12-hex>`)
// used when two distinct sessions supply colliding raw tool_call_id values (e.g. `call_1`).
func ScopedToolCallID(sessionKey, rawToolCallID string) string {
	sessionKey = strings.TrimSpace(sessionKey)
	rawToolCallID = strings.TrimSpace(rawToolCallID)
	if sessionKey == "" || rawToolCallID == "" {
		return rawToolCallID
	}
	sum := sha256.Sum256([]byte(sessionKey))
	suffix := "@" + hex.EncodeToString(sum[:])[:12]
	if strings.HasSuffix(rawToolCallID, suffix) {
		return rawToolCallID
	}
	return rawToolCallID + suffix
}

func (s *Store) InsertToolCallPre(ctx context.Context, tc ToolCallRecord) error {
	_, err := s.InsertToolCallPreResolved(ctx, tc)
	return err
}

// InsertToolCallPreResolved inserts or updates a PreToolUse record and returns the effective
// tool_call_id persisted in SQLite. When another session already owns raw tc.ToolCallID, the row
// is stored under ScopedToolCallID(tc.SessionKey, tc.ToolCallID) inside a BEGIN IMMEDIATE
// transaction so concurrent or sequential sessions never overwrite or invalidate each other's rows.
func (s *Store) InsertToolCallPreResolved(ctx context.Context, tc ToolCallRecord) (string, error) {
	if tc.StartedAt == "" {
		tc.StartedAt = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if tc.Status == "" {
		if tc.HookDecision == "deny" {
			tc.Status = "denied"
		} else {
			tc.Status = "running"
		}
	}
	hostExec := 0
	if tc.HostExec {
		hostExec = 1
	}
	stripped := 0
	if tc.BypassStripped {
		stripped = 1
	}
	if err := s.UpsertSession(ctx, SessionUpsert{
		SessionKey:     tc.SessionKey,
		Harness:        tc.Harness,
		ConversationID: tc.ConversationID,
		Title:          tc.SessionTitle,
		WorkspacePath:  tc.WorkspacePath,
		ModelName:      tc.ModelName,
	}); err != nil {
		return "", err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()

	if tc.ToolCallID != "" && tc.SessionKey != "" && tc.SessionKey != "agy:unknown" {
		var existingSK string
		qErr := tx.QueryRowContext(ctx, `SELECT session_key FROM tool_calls WHERE tool_call_id = ?`, tc.ToolCallID).Scan(&existingSK)
		if qErr == nil {
			if existingSK != "" && existingSK != "agy:unknown" && existingSK != tc.SessionKey {
				tc.ToolCallID = ScopedToolCallID(tc.SessionKey, tc.ToolCallID)
			}
		} else if !errors.Is(qErr, sql.ErrNoRows) {
			return "", qErr
		}
	}

	_, err = tx.ExecContext(ctx, `
INSERT INTO tool_calls (
	tool_call_id, session_key, harness, conversation_id, workspace_path, cwd,
	step_idx, model_name, user_prompt_preview, started_at, ended_at, duration_ms,
	tool_name, host_exec, bypass_stripped, target_summary, args_json, hook_decision, hook_reason,
	status, error_text, exec_token
) VALUES (?, ?, ?, NULLIF(?, ''), NULLIF(?, ''), NULLIF(?, ''), ?, NULLIF(?, ''), NULLIF(?, ''), ?, NULLIF(?, ''), ?, ?, ?, ?, NULLIF(?, ''), NULLIF(?, ''), ?, NULLIF(?, ''), ?, NULLIF(?, ''), NULLIF(?, ''))
ON CONFLICT(tool_call_id) DO UPDATE SET
	session_key         = CASE WHEN (NULLIF(excluded.exec_token, '') IS NOT NULL OR tool_calls.session_key = 'agy:unknown') AND excluded.session_key != '' THEN excluded.session_key ELSE tool_calls.session_key END,
	harness             = CASE WHEN (NULLIF(excluded.exec_token, '') IS NOT NULL OR tool_calls.session_key = 'agy:unknown') AND excluded.harness != '' THEN excluded.harness ELSE tool_calls.harness END,
	conversation_id     = CASE WHEN (NULLIF(excluded.exec_token, '') IS NOT NULL OR tool_calls.session_key = 'agy:unknown') THEN excluded.conversation_id ELSE COALESCE(tool_calls.conversation_id, excluded.conversation_id) END,
	workspace_path      = CASE WHEN (NULLIF(excluded.exec_token, '') IS NOT NULL OR tool_calls.session_key = 'agy:unknown') THEN excluded.workspace_path ELSE COALESCE(tool_calls.workspace_path, excluded.workspace_path) END,
	cwd                 = CASE WHEN (NULLIF(excluded.exec_token, '') IS NOT NULL OR tool_calls.session_key = 'agy:unknown') THEN excluded.cwd ELSE COALESCE(tool_calls.cwd, excluded.cwd) END,
	step_idx            = CASE WHEN (NULLIF(excluded.exec_token, '') IS NOT NULL OR tool_calls.session_key = 'agy:unknown') THEN excluded.step_idx ELSE COALESCE(tool_calls.step_idx, excluded.step_idx) END,
	model_name          = CASE WHEN (NULLIF(excluded.exec_token, '') IS NOT NULL OR tool_calls.session_key = 'agy:unknown') THEN excluded.model_name ELSE COALESCE(tool_calls.model_name, excluded.model_name) END,
	user_prompt_preview = CASE WHEN (NULLIF(excluded.exec_token, '') IS NOT NULL OR tool_calls.session_key = 'agy:unknown') THEN excluded.user_prompt_preview ELSE COALESCE(tool_calls.user_prompt_preview, excluded.user_prompt_preview) END,
	started_at          = CASE WHEN (NULLIF(excluded.exec_token, '') IS NOT NULL OR tool_calls.session_key = 'agy:unknown') THEN excluded.started_at ELSE tool_calls.started_at END,
	ended_at            = CASE WHEN (NULLIF(excluded.exec_token, '') IS NOT NULL OR tool_calls.session_key = 'agy:unknown') THEN NULL ELSE COALESCE(excluded.ended_at, tool_calls.ended_at) END,
	duration_ms         = CASE WHEN (NULLIF(excluded.exec_token, '') IS NOT NULL OR tool_calls.session_key = 'agy:unknown') THEN NULL ELSE COALESCE(excluded.duration_ms, tool_calls.duration_ms) END,
	tool_name           = CASE WHEN (NULLIF(excluded.exec_token, '') IS NOT NULL OR tool_calls.session_key = 'agy:unknown') AND excluded.tool_name != '' THEN excluded.tool_name ELSE tool_calls.tool_name END,
	host_exec           = CASE WHEN (NULLIF(excluded.exec_token, '') IS NOT NULL OR tool_calls.session_key = 'agy:unknown') THEN excluded.host_exec ELSE tool_calls.host_exec END,
	bypass_stripped     = CASE WHEN (NULLIF(excluded.exec_token, '') IS NOT NULL OR tool_calls.session_key = 'agy:unknown') THEN excluded.bypass_stripped ELSE tool_calls.bypass_stripped END,
	target_summary      = CASE WHEN (NULLIF(excluded.exec_token, '') IS NOT NULL OR tool_calls.session_key = 'agy:unknown') THEN excluded.target_summary ELSE COALESCE(tool_calls.target_summary, excluded.target_summary) END,
	args_json           = CASE WHEN (NULLIF(excluded.exec_token, '') IS NOT NULL OR tool_calls.session_key = 'agy:unknown') THEN excluded.args_json ELSE COALESCE(tool_calls.args_json, excluded.args_json) END,
	hook_decision       = excluded.hook_decision,
	hook_reason         = excluded.hook_reason,
	status              = excluded.status,
	error_text          = CASE WHEN (NULLIF(excluded.exec_token, '') IS NOT NULL OR tool_calls.session_key = 'agy:unknown') THEN NULL ELSE COALESCE(excluded.error_text, tool_calls.error_text) END,
	exec_consumed       = CASE
		WHEN NULLIF(excluded.exec_token, '') IS NOT NULL
		     AND (tool_calls.exec_token IS NULL OR tool_calls.exec_token != excluded.exec_token)
		THEN 0
		ELSE tool_calls.exec_consumed
	END,
	exec_token          = CASE
		WHEN NULLIF(excluded.exec_token, '') IS NOT NULL THEN excluded.exec_token
		WHEN tool_calls.session_key = 'agy:unknown' THEN NULL
		ELSE tool_calls.exec_token
	END
`,
		tc.ToolCallID, tc.SessionKey, tc.Harness, tc.ConversationID, tc.WorkspacePath, tc.Cwd,
		tc.StepIdx, tc.ModelName, tc.UserPromptPreview, tc.StartedAt, tc.EndedAt, tc.DurationMs,
		tc.ToolName, hostExec, stripped, tc.TargetSummary, tc.ArgsJSON, tc.HookDecision, tc.HookReason,
		tc.Status, tc.ErrorText, tc.ExecToken,
	)
	if err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return tc.ToolCallID, nil
}

// ConsumeExecTokenFast atomically marks a live unconsumed allow-decision exec_token as consumed,
// returning (true, nil) strictly when exactly one row transitioned from exec_consumed = 0 to 1.
func (s *Store) ConsumeExecTokenFast(ctx context.Context, token string) (bool, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return false, nil
	}
	res, err := s.db.ExecContext(ctx, `
UPDATE tool_calls
SET exec_consumed = 1
WHERE exec_token = ? AND exec_consumed = 0 AND hook_decision = 'allow' AND ended_at IS NULL
`, token)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

// HasLiveExecToken checks (without consuming) whether token corresponds to a live, unconsumed,
// allowed tool_calls row matching (harness, sessionID, toolCallID, workspacePath, cwd).
func (s *Store) HasLiveExecToken(ctx context.Context, token, harness, sessionID, toolCallID, workspacePath, cwd string) bool {
	token = strings.TrimSpace(token)
	if token == "" {
		return false
	}
	var recToolCallID, recSessionKey, recHarness, recConvID, recWS, recCwd string
	err := s.db.QueryRowContext(ctx, `
SELECT tool_call_id, session_key, harness, COALESCE(conversation_id, ''), COALESCE(workspace_path, ''), COALESCE(cwd, '')
FROM tool_calls
WHERE exec_token = ? AND exec_consumed = 0 AND hook_decision = 'allow' AND ended_at IS NULL
LIMIT 1
`, token).Scan(&recToolCallID, &recSessionKey, &recHarness, &recConvID, &recWS, &recCwd)
	if err != nil {
		return false
	}
	if strings.TrimSpace(harness) != "" && recHarness != strings.TrimSpace(harness) {
		return false
	}
	wantSess := strings.TrimSpace(sessionID)
	gotSess := strings.TrimSpace(recConvID)
	if gotSess == "" {
		gotSess = "default"
	}
	if wantSess == "" {
		wantSess = "default"
	}
	if gotSess != wantSess {
		return false
	}
	wantTC := strings.TrimSpace(toolCallID)
	if wantTC != "" && !strings.HasPrefix(wantTC, "syn-") {
		gotTC := strings.TrimSpace(recToolCallID)
		if gotTC != wantTC && gotTC != ScopedToolCallID(recSessionKey, wantTC) {
			return false
		}
	}
	if paths.RealPathClean(recWS) != paths.RealPathClean(workspacePath) {
		return false
	}
	if paths.RealPathClean(recCwd) != paths.RealPathClean(cwd) {
		return false
	}
	return true
}

// ConsumeExecToken atomically marks an unconsumed exec_token as consumed and returns its ToolCallRecord.
func (s *Store) ConsumeExecToken(ctx context.Context, token string) (*ToolCallRecord, bool, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, false, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := tx.QueryContext(ctx, `
SELECT tool_call_id, session_key, harness, conversation_id, workspace_path, cwd,
       step_idx, model_name, user_prompt_preview, started_at, ended_at, duration_ms,
       tool_name, host_exec, bypass_stripped, target_summary, args_json, hook_decision, hook_reason,
       status, error_text
FROM tool_calls
WHERE exec_token = ? AND exec_consumed = 0 AND hook_decision = 'allow' AND ended_at IS NULL
LIMIT 1
`, token)
	if err != nil {
		return nil, false, err
	}
	if !rows.Next() {
		rowErr := rows.Err()
		rows.Close()
		return nil, false, rowErr
	}
	tc, err := scanToolCallRow(rows)
	rows.Close()
	if err != nil {
		return nil, false, err
	}

	res, err := tx.ExecContext(ctx, `
UPDATE tool_calls
SET exec_consumed = 1
WHERE tool_call_id = ? AND exec_consumed = 0 AND hook_decision = 'allow' AND ended_at IS NULL
`, tc.ToolCallID)
	if err != nil {
		return nil, false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return nil, false, err
	}
	if n != 1 {
		return nil, false, nil
	}
	if err := tx.Commit(); err != nil {
		return nil, false, err
	}
	return &tc, true, nil
}

func (s *Store) FinalizeToolCallPost(ctx context.Context, toolCallID string, endedAt time.Time, errorText string) error {
	return s.FinalizeToolCallPostForSession(ctx, toolCallID, "", endedAt, errorText)
}

// FinalizeToolCallPostForSession finalizes a tool_calls row on PostToolUse while scoping
// lookup and placeholder insertion by sessionKey so a PostToolUse event from one session
// can never finalize or invalidate another session's overlapping tool call.
func (s *Store) FinalizeToolCallPostForSession(ctx context.Context, toolCallID, sessionKey string, endedAt time.Time, errorText string) error {
	toolCallID = strings.TrimSpace(toolCallID)
	sessionKey = strings.TrimSpace(sessionKey)
	if endedAt.IsZero() {
		endedAt = time.Now().UTC()
	}
	endStr := endedAt.UTC().Format(time.RFC3339Nano)

	computeOutcome := func(startedStr, curStatus string) (*int64, string) {
		var durMs *int64
		if startedStr != "" {
			if st, pErr := time.Parse(time.RFC3339Nano, startedStr); pErr == nil {
				d := endedAt.Sub(st).Milliseconds()
				if d < 0 {
					d = 0
				}
				durMs = &d
			}
		}
		status := "ok"
		if curStatus == "denied" {
			status = "denied"
		} else if strings.TrimSpace(errorText) != "" {
			status = "error"
		}
		return durMs, status
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if sessionKey == "" {
		var startedStr, curStatus string
		_ = tx.QueryRowContext(ctx, `SELECT started_at, status FROM tool_calls WHERE tool_call_id = ?`, toolCallID).Scan(&startedStr, &curStatus)
		durMs, status := computeOutcome(startedStr, curStatus)
		res, err := tx.ExecContext(ctx, `
UPDATE tool_calls
SET ended_at = ?, duration_ms = COALESCE(?, duration_ms), status = ?, error_text = NULLIF(?, ''), exec_consumed = 1
WHERE tool_call_id = ?
`, endStr, durMs, status, errorText, toolCallID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			_, err = tx.ExecContext(ctx, `
INSERT INTO tool_calls (
	tool_call_id, session_key, harness, started_at, ended_at, duration_ms,
	tool_name, hook_decision, status, error_text, exec_consumed
) VALUES (?, 'agy:unknown', 'agy', ?, ?, 0, 'unknown', 'allow', ?, NULLIF(?, ''), 1)
`, toolCallID, endStr, endStr, status, errorText)
			if err != nil {
				return err
			}
		}
		return tx.Commit()
	}

	scopedID := ScopedToolCallID(sessionKey, toolCallID)
	if scopedID != "" && scopedID != toolCallID {
		var startedStr, curStatus string
		if qErr := tx.QueryRowContext(ctx, `
SELECT started_at, status FROM tool_calls WHERE tool_call_id = ? AND session_key = ?
`, scopedID, sessionKey).Scan(&startedStr, &curStatus); qErr == nil {
			durMs, status := computeOutcome(startedStr, curStatus)
			if _, err := tx.ExecContext(ctx, `
UPDATE tool_calls
SET ended_at = ?, duration_ms = COALESCE(?, duration_ms), status = ?, error_text = NULLIF(?, ''), exec_consumed = 1
WHERE tool_call_id = ? AND session_key = ?
`, endStr, durMs, status, errorText, scopedID, sessionKey); err != nil {
				return err
			}
			return tx.Commit()
		} else if !errors.Is(qErr, sql.ErrNoRows) {
			return qErr
		}
	}

	var existingSK, startedStr, curStatus string
	qErr := tx.QueryRowContext(ctx, `
SELECT session_key, started_at, status FROM tool_calls WHERE tool_call_id = ?
`, toolCallID).Scan(&existingSK, &startedStr, &curStatus)
	if qErr != nil && !errors.Is(qErr, sql.ErrNoRows) {
		return qErr
	}

	if qErr == nil && (existingSK == sessionKey || existingSK == "agy:unknown") {
		durMs, status := computeOutcome(startedStr, curStatus)
		res, err := tx.ExecContext(ctx, `
UPDATE tool_calls
SET ended_at = ?, duration_ms = COALESCE(?, duration_ms), status = ?, error_text = NULLIF(?, ''), exec_consumed = 1
WHERE tool_call_id = ? AND (session_key = ? OR session_key = 'agy:unknown')
`, endStr, durMs, status, errorText, toolCallID, sessionKey)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			return tx.Commit()
		}
	}

	placeholderID := toolCallID
	if qErr == nil && existingSK != sessionKey && existingSK != "agy:unknown" {
		placeholderID = scopedID
	}
	harness := "agy"
	if h, _, ok := strings.Cut(sessionKey, ":"); ok && h != "" {
		harness = h
	}
	_, status := computeOutcome("", "")
	if _, err := tx.ExecContext(ctx, `
INSERT INTO tool_calls (
	tool_call_id, session_key, harness, started_at, ended_at, duration_ms,
	tool_name, hook_decision, status, error_text, exec_consumed
) VALUES (?, ?, ?, ?, ?, 0, 'unknown', 'allow', ?, NULLIF(?, ''), 1)
ON CONFLICT(tool_call_id) DO UPDATE SET
	ended_at = excluded.ended_at,
	duration_ms = COALESCE(tool_calls.duration_ms, excluded.duration_ms),
	status = CASE WHEN tool_calls.status = 'denied' THEN 'denied' ELSE excluded.status END,
	error_text = COALESCE(excluded.error_text, tool_calls.error_text),
	exec_consumed = 1
WHERE tool_calls.session_key = excluded.session_key
`, placeholderID, sessionKey, harness, endStr, endStr, status, errorText); err != nil {
		return err
	}
	return tx.Commit()
}

type QueryToolCallsFilter struct {
	SessionKey     string
	ConversationID string
	ToolName       string
	HostExecOnly   bool
	HookDecision   string
	Status         string
	TargetContains string
	Since          string
	Limit          int
}

func (s *Store) QueryToolCalls(ctx context.Context, f QueryToolCallsFilter) ([]ToolCallRecord, error) {
	if f.Limit <= 0 {
		f.Limit = 100
	}
	var conds []string
	var args []any
	if f.SessionKey != "" {
		convPart := extractConvFromSessionKey(f.SessionKey)
		conds = append(conds, "(session_key = ? OR conversation_id = ?)")
		args = append(args, f.SessionKey, convPart)
	}
	if f.ConversationID != "" {
		conds = append(conds, "conversation_id = ?")
		args = append(args, f.ConversationID)
	}
	if f.ToolName != "" {
		conds = append(conds, "tool_name = ?")
		args = append(args, f.ToolName)
	}
	if f.HostExecOnly {
		conds = append(conds, "host_exec = 1")
	}
	if f.HookDecision != "" {
		conds = append(conds, "hook_decision = ?")
		args = append(args, f.HookDecision)
	}
	if f.Status != "" {
		conds = append(conds, "status = ?")
		args = append(args, f.Status)
	}
	if f.TargetContains != "" {
		conds = append(conds, "target_summary LIKE ?")
		args = append(args, "%"+f.TargetContains+"%")
	}
	if f.Since != "" {
		conds = append(conds, "started_at >= ?")
		args = append(args, f.Since)
	}
	where := ""
	if len(conds) > 0 {
		where = "WHERE " + strings.Join(conds, " AND ")
	}
	args = append(args, f.Limit)

	rows, err := s.db.QueryContext(ctx, fmt.Sprintf(`
SELECT tool_call_id, session_key, harness, conversation_id, workspace_path, cwd,
       step_idx, model_name, user_prompt_preview, started_at, ended_at, duration_ms,
       tool_name, host_exec, bypass_stripped, target_summary, args_json, hook_decision, hook_reason,
       status, error_text
FROM tool_calls
%s
ORDER BY started_at DESC
LIMIT ?
`, where), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ToolCallRecord
	for rows.Next() {
		tc, err := scanToolCallRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, tc)
	}
	if out == nil {
		out = []ToolCallRecord{}
	}
	return out, rows.Err()
}

func (s *Store) GetToolCallByID(ctx context.Context, toolCallID string) (*ToolCallRecord, error) {
	if toolCallID == "" {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT tool_call_id, session_key, harness, conversation_id, workspace_path, cwd,
       step_idx, model_name, user_prompt_preview, started_at, ended_at, duration_ms,
       tool_name, host_exec, bypass_stripped, target_summary, args_json, hook_decision, hook_reason,
       status, error_text
FROM tool_calls WHERE tool_call_id = ? LIMIT 1
`, toolCallID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, nil
	}
	tc, err := scanToolCallRow(rows)
	if err != nil {
		return nil, err
	}
	return &tc, nil
}

func scanToolCallRow(rows *sql.Rows) (ToolCallRecord, error) {
	var tc ToolCallRecord
	var convID, ws, cwd, model, prompt, ended, target, argsJSON, reason, errTxt sql.NullString
	var stepIdx, durMs sql.NullInt64
	var hostExec, stripped int
	if err := rows.Scan(
		&tc.ToolCallID, &tc.SessionKey, &tc.Harness, &convID, &ws, &cwd,
		&stepIdx, &model, &prompt, &tc.StartedAt, &ended, &durMs,
		&tc.ToolName, &hostExec, &stripped, &target, &argsJSON, &tc.HookDecision, &reason,
		&tc.Status, &errTxt,
	); err != nil {
		return tc, err
	}
	tc.ConversationID = convID.String
	tc.WorkspacePath = ws.String
	tc.Cwd = cwd.String
	if stepIdx.Valid {
		v := int(stepIdx.Int64)
		tc.StepIdx = &v
	}
	tc.ModelName = model.String
	tc.UserPromptPreview = prompt.String
	tc.EndedAt = ended.String
	if durMs.Valid {
		v := durMs.Int64
		tc.DurationMs = &v
	}
	tc.HostExec = hostExec != 0
	tc.BypassStripped = stripped != 0
	tc.TargetSummary = target.String
	tc.ArgsJSON = argsJSON.String
	tc.HookReason = reason.String
	tc.ErrorText = errTxt.String
	return tc, nil
}

type RequestRecord struct {
	ID                int64               `json:"id"`
	Timestamp         string              `json:"timestamp"`
	SessionKey        string              `json:"sessionKey"`
	ToolCallID        string              `json:"toolCallId,omitempty"`
	Harness           string              `json:"harness"`
	ConversationID    string              `json:"conversationId,omitempty"`
	WorkspacePath     string              `json:"workspacePath,omitempty"`
	PID               int                 `json:"pid,omitempty"`
	PPID              int                 `json:"ppid,omitempty"`
	ExePath           string              `json:"exePath,omitempty"`
	Argv              []string            `json:"argv,omitempty"`
	Cwd               string              `json:"cwd,omitempty"`
	Scheme            string              `json:"scheme"`
	Method            string              `json:"method"`
	Host              string              `json:"host"`
	Port              int                 `json:"port"`
	Path              string              `json:"path"`
	ReqHeaders        map[string][]string `json:"reqHeaders,omitempty"`
	ReqBody           *string             `json:"reqBody,omitempty"`
	ReqSizeBytes      int64               `json:"reqSizeBytes"`
	ReqBodyTruncated  bool                `json:"reqBodyTruncated"`
	ReqBodyOmitted    *string             `json:"reqBodyOmitted,omitempty"`
	CredentialHashes  []string            `json:"credentialHashes"`
	CredentialBinding string              `json:"credentialBinding,omitempty"`
	Decision          string              `json:"decision"`
	DecisionSource    string              `json:"decisionSource"`
	MatchedRuleID     string              `json:"matchedRuleId,omitempty"`
	StatusCode        *int                `json:"statusCode,omitempty"`
	RespHeaders       map[string][]string `json:"respHeaders,omitempty"`
	RespBody          *string             `json:"respBody,omitempty"`
	RespSizeBytes     int64               `json:"respSizeBytes"`
	RespBodyTruncated bool                `json:"respBodyTruncated"`
	RespBodyOmitted   *string             `json:"respBodyOmitted,omitempty"`
	DurationMs        int64               `json:"durationMs"`
	ErrorText         string              `json:"errorText,omitempty"`
	ParentToolCall    *ToolCallRecord     `json:"parentToolCall,omitempty"`
}

func (s *Store) InsertRequest(ctx context.Context, r *RequestRecord) (int64, error) {
	if r.Timestamp == "" {
		r.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if r.Harness == "" {
		r.Harness = "agy"
	}
	if r.SessionKey == "" {
		r.SessionKey = r.Harness + ":default"
	}
	if err := s.UpsertSession(ctx, SessionUpsert{
		SessionKey:     r.SessionKey,
		Harness:        r.Harness,
		ConversationID: r.ConversationID,
		WorkspacePath:  r.WorkspacePath,
	}); err != nil {
		return 0, err
	}

	var argvJSON, reqHdrJSON, respHdrJSON *string
	if len(r.Argv) > 0 {
		b, _ := json.Marshal(r.Argv)
		str := string(b)
		argvJSON = &str
	}
	if len(r.ReqHeaders) > 0 {
		b, _ := json.Marshal(r.ReqHeaders)
		str := string(b)
		reqHdrJSON = &str
	}
	if len(r.RespHeaders) > 0 {
		b, _ := json.Marshal(r.RespHeaders)
		str := string(b)
		respHdrJSON = &str
	}
	credHashes := "[]"
	if len(r.CredentialHashes) > 0 {
		b, _ := json.Marshal(r.CredentialHashes)
		credHashes = string(b)
	}
	reqTrunc := 0
	if r.ReqBodyTruncated {
		reqTrunc = 1
	}
	respTrunc := 0
	if r.RespBodyTruncated {
		respTrunc = 1
	}
	var pidPtr, ppidPtr *int
	if r.PID > 0 {
		pidPtr = &r.PID
	}
	if r.PPID > 0 {
		ppidPtr = &r.PPID
	}

	res, err := s.db.ExecContext(ctx, `
INSERT INTO requests (
	timestamp, session_key, tool_call_id, harness, conversation_id, workspace_path,
	pid, ppid, exe_path, argv_json, cwd,
	scheme, method, host, port, path,
	req_headers_json, req_body, req_size_bytes, req_body_truncated, req_body_omitted,
	credential_hashes, credential_binding, decision, decision_source, matched_rule_id, status_code,
	resp_headers_json, resp_body, resp_size_bytes, resp_body_truncated, resp_body_omitted,
	duration_ms, error_text
) VALUES (
	?, ?, NULLIF(?, ''), ?, NULLIF(?, ''), NULLIF(?, ''),
	?, ?, NULLIF(?, ''), ?, NULLIF(?, ''),
	?, ?, ?, ?, ?,
	?, ?, ?, ?, ?,
	?, NULLIF(?, ''), ?, ?, NULLIF(?, ''), ?,
	?, ?, ?, ?, ?,
	?, NULLIF(?, '')
)`,
		r.Timestamp, r.SessionKey, r.ToolCallID, r.Harness, r.ConversationID, r.WorkspacePath,
		pidPtr, ppidPtr, r.ExePath, argvJSON, r.Cwd,
		r.Scheme, r.Method, r.Host, r.Port, r.Path,
		reqHdrJSON, r.ReqBody, r.ReqSizeBytes, reqTrunc, r.ReqBodyOmitted,
		credHashes, r.CredentialBinding, r.Decision, r.DecisionSource, r.MatchedRuleID, r.StatusCode,
		respHdrJSON, r.RespBody, r.RespSizeBytes, respTrunc, r.RespBodyOmitted,
		r.DurationMs, r.ErrorText,
	)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err == nil {
		r.ID = id
	}
	return id, err
}

type QueryTrafficFilter struct {
	SessionKey     string
	ConversationID string
	ToolCallID     string
	Host           string
	Method         string
	Decision       string
	StatusCode     *int
	PathContains   string
	BodyContains   string
	BlockedOnly    bool
	Since          string
	Limit          int
	IncludeBodies  bool
}

func (s *Store) QueryRequests(ctx context.Context, f QueryTrafficFilter) ([]RequestRecord, error) {
	if f.Limit <= 0 {
		f.Limit = 100
	}
	var conds []string
	var args []any

	if f.SessionKey != "" {
		convPart := extractConvFromSessionKey(f.SessionKey)
		conds = append(conds, "(session_key = ? OR conversation_id = ?)")
		args = append(args, f.SessionKey, convPart)
	}
	if f.ConversationID != "" {
		conds = append(conds, "conversation_id = ?")
		args = append(args, f.ConversationID)
	}
	if f.ToolCallID != "" {
		conds = append(conds, "tool_call_id = ?")
		args = append(args, f.ToolCallID)
	}
	if f.Host != "" {
		conds = append(conds, "host = ?")
		args = append(args, strings.ToLower(f.Host))
	}
	if f.Method != "" {
		conds = append(conds, "method = ?")
		args = append(args, strings.ToUpper(f.Method))
	}
	if f.Decision != "" {
		conds = append(conds, "decision = ?")
		args = append(args, f.Decision)
	}
	if f.BlockedOnly {
		conds = append(conds, "decision = 'deny'")
	}
	if f.StatusCode != nil {
		conds = append(conds, "status_code = ?")
		args = append(args, *f.StatusCode)
	}
	if f.PathContains != "" {
		conds = append(conds, "path LIKE ?")
		args = append(args, "%"+f.PathContains+"%")
	}
	if f.BodyContains != "" {
		like := "%" + f.BodyContains + "%"
		conds = append(conds, "(req_body LIKE ? OR resp_body LIKE ?)")
		args = append(args, like, like)
	}
	if f.Since != "" {
		conds = append(conds, "timestamp >= ?")
		args = append(args, f.Since)
	}

	where := ""
	if len(conds) > 0 {
		where = "WHERE " + strings.Join(conds, " AND ")
	}
	args = append(args, f.Limit)

	rows, err := s.db.QueryContext(ctx, fmt.Sprintf(`
SELECT id, timestamp, session_key, tool_call_id, harness, conversation_id, workspace_path,
       pid, ppid, exe_path, argv_json, cwd,
       scheme, method, host, port, path,
       req_headers_json, req_body, req_size_bytes, req_body_truncated, req_body_omitted,
       credential_hashes, credential_binding, decision, decision_source, matched_rule_id, status_code,
       resp_headers_json, resp_body, resp_size_bytes, resp_body_truncated, resp_body_omitted,
       duration_ms, error_text
FROM requests
%s
ORDER BY id DESC
LIMIT ?
`, where), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []RequestRecord
	for rows.Next() {
		rec, err := scanRequestRow(rows, f.IncludeBodies)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	if out == nil {
		out = []RequestRecord{}
	}
	return out, rows.Err()
}

func (s *Store) GetRequestDetail(ctx context.Context, id int64) (*RequestRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT id, timestamp, session_key, tool_call_id, harness, conversation_id, workspace_path,
       pid, ppid, exe_path, argv_json, cwd,
       scheme, method, host, port, path,
       req_headers_json, req_body, req_size_bytes, req_body_truncated, req_body_omitted,
       credential_hashes, credential_binding, decision, decision_source, matched_rule_id, status_code,
       resp_headers_json, resp_body, resp_size_bytes, resp_body_truncated, resp_body_omitted,
       duration_ms, error_text
FROM requests WHERE id = ? LIMIT 1
`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, nil
	}
	rec, err := scanRequestRow(rows, true)
	if err != nil {
		return nil, err
	}
	if rec.ToolCallID != "" {
		if tc, err := s.GetToolCallByID(ctx, rec.ToolCallID); err == nil {
			rec.ParentToolCall = tc
		}
	}
	return &rec, nil
}

func scanRequestRow(rows *sql.Rows, includeBodies bool) (RequestRecord, error) {
	var r RequestRecord
	var tcID, convID, ws, exe, argvStr, cwd sql.NullString
	var pid, ppid, statusCode sql.NullInt64
	var reqHdrStr, reqBodyStr, reqOmitStr, credStr, credBindStr, matchedRuleStr sql.NullString
	var respHdrStr, respBodyStr, respOmitStr, errTxt sql.NullString
	var reqTrunc, respTrunc int

	if err := rows.Scan(
		&r.ID, &r.Timestamp, &r.SessionKey, &tcID, &r.Harness, &convID, &ws,
		&pid, &ppid, &exe, &argvStr, &cwd,
		&r.Scheme, &r.Method, &r.Host, &r.Port, &r.Path,
		&reqHdrStr, &reqBodyStr, &r.ReqSizeBytes, &reqTrunc, &reqOmitStr,
		&credStr, &credBindStr, &r.Decision, &r.DecisionSource, &matchedRuleStr, &statusCode,
		&respHdrStr, &respBodyStr, &r.RespSizeBytes, &respTrunc, &respOmitStr,
		&r.DurationMs, &errTxt,
	); err != nil {
		return r, err
	}

	r.ToolCallID = tcID.String
	r.ConversationID = convID.String
	r.WorkspacePath = ws.String
	if pid.Valid {
		r.PID = int(pid.Int64)
	}
	if ppid.Valid {
		r.PPID = int(ppid.Int64)
	}
	r.ExePath = exe.String
	if argvStr.Valid && argvStr.String != "" {
		_ = json.Unmarshal([]byte(argvStr.String), &r.Argv)
	}
	r.Cwd = cwd.String
	r.ReqBodyTruncated = reqTrunc != 0
	if reqOmitStr.Valid {
		v := reqOmitStr.String
		r.ReqBodyOmitted = &v
	}
	if credStr.Valid && credStr.String != "" {
		_ = json.Unmarshal([]byte(credStr.String), &r.CredentialHashes)
	}
	if r.CredentialHashes == nil {
		r.CredentialHashes = []string{}
	}
	r.CredentialBinding = credBindStr.String
	r.MatchedRuleID = matchedRuleStr.String
	if statusCode.Valid {
		v := int(statusCode.Int64)
		r.StatusCode = &v
	}
	r.RespBodyTruncated = respTrunc != 0
	if respOmitStr.Valid {
		v := respOmitStr.String
		r.RespBodyOmitted = &v
	}
	r.ErrorText = errTxt.String

	if includeBodies {
		if reqHdrStr.Valid && reqHdrStr.String != "" {
			_ = json.Unmarshal([]byte(reqHdrStr.String), &r.ReqHeaders)
		}
		if reqBodyStr.Valid {
			v := reqBodyStr.String
			r.ReqBody = &v
		}
		if respHdrStr.Valid && respHdrStr.String != "" {
			_ = json.Unmarshal([]byte(respHdrStr.String), &r.RespHeaders)
		}
		if respBodyStr.Valid {
			v := respBodyStr.String
			r.RespBody = &v
		}
	}
	return r, nil
}

type SSHEventRecord struct {
	ID             int64  `json:"id"`
	Timestamp      string `json:"timestamp"`
	SessionKey     string `json:"sessionKey"`
	ToolCallID     string `json:"toolCallId,omitempty"`
	Harness        string `json:"harness"`
	ConversationID string `json:"conversationId,omitempty"`
	WorkspacePath  string `json:"workspacePath,omitempty"`
	Kind           string `json:"kind"` // git-sign | ssh-auth | ssh-connect | agent-denied
	KeyFingerprint string `json:"keyFingerprint,omitempty"`
	Namespace      string `json:"namespace,omitempty"`
	RemoteHost     string `json:"remoteHost,omitempty"`
	RemotePort     int    `json:"remotePort,omitempty"`
	Decision       string `json:"decision"`
	Reason         string `json:"reason,omitempty"`
	DurationMs     int64  `json:"durationMs"`
}

func (s *Store) InsertSSHEvent(ctx context.Context, ev *SSHEventRecord) (int64, error) {
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if ev.Harness == "" {
		ev.Harness = "agy"
	}
	if ev.SessionKey == "" {
		ev.SessionKey = ev.Harness + ":default"
	}
	_ = s.UpsertSession(ctx, SessionUpsert{
		SessionKey:     ev.SessionKey,
		Harness:        ev.Harness,
		ConversationID: ev.ConversationID,
		WorkspacePath:  ev.WorkspacePath,
	})
	var portPtr *int
	if ev.RemotePort > 0 {
		portPtr = &ev.RemotePort
	}
	res, err := s.db.ExecContext(ctx, `
INSERT INTO ssh_events (
	timestamp, session_key, tool_call_id, harness, conversation_id, workspace_path,
	kind, key_fingerprint, namespace, remote_host, remote_port, decision, reason, duration_ms
) VALUES (?, ?, NULLIF(?, ''), ?, NULLIF(?, ''), NULLIF(?, ''), ?, NULLIF(?, ''), NULLIF(?, ''), NULLIF(?, ''), ?, ?, NULLIF(?, ''), ?)
`,
		ev.Timestamp, ev.SessionKey, ev.ToolCallID, ev.Harness, ev.ConversationID, ev.WorkspacePath,
		ev.Kind, ev.KeyFingerprint, ev.Namespace, ev.RemoteHost, portPtr, ev.Decision, ev.Reason, ev.DurationMs,
	)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err == nil {
		ev.ID = id
	}
	return id, err
}

func (s *Store) QuerySSHEvents(ctx context.Context, sessionKey, conversationID, since string, limit int) ([]SSHEventRecord, error) {
	if limit <= 0 {
		limit = 100
	}
	var conds []string
	var args []any
	if sessionKey != "" {
		convPart := extractConvFromSessionKey(sessionKey)
		conds = append(conds, "(session_key = ? OR conversation_id = ?)")
		args = append(args, sessionKey, convPart)
	}
	if conversationID != "" {
		conds = append(conds, "conversation_id = ?")
		args = append(args, conversationID)
	}
	if since != "" {
		conds = append(conds, "timestamp >= ?")
		args = append(args, since)
	}
	where := ""
	if len(conds) > 0 {
		where = "WHERE " + strings.Join(conds, " AND ")
	}
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, fmt.Sprintf(`
SELECT id, timestamp, session_key, tool_call_id, harness, conversation_id, workspace_path,
       kind, key_fingerprint, namespace, remote_host, remote_port, decision, reason, duration_ms
FROM ssh_events %s ORDER BY id DESC LIMIT ?
`, where), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []SSHEventRecord
	for rows.Next() {
		var ev SSHEventRecord
		var tc, conv, ws, fp, ns, rhost, reason sql.NullString
		var rport sql.NullInt64
		if err := rows.Scan(
			&ev.ID, &ev.Timestamp, &ev.SessionKey, &tc, &ev.Harness, &conv, &ws,
			&ev.Kind, &fp, &ns, &rhost, &rport, &ev.Decision, &reason, &ev.DurationMs,
		); err != nil {
			return nil, err
		}
		ev.ToolCallID = tc.String
		ev.ConversationID = conv.String
		ev.WorkspacePath = ws.String
		ev.KeyFingerprint = fp.String
		ev.Namespace = ns.String
		ev.RemoteHost = rhost.String
		if rport.Valid {
			ev.RemotePort = int(rport.Int64)
		}
		ev.Reason = reason.String
		out = append(out, ev)
	}
	if out == nil {
		out = []SSHEventRecord{}
	}
	return out, rows.Err()
}

type SecurityAlertRecord struct {
	ID             int64  `json:"id"`
	Timestamp      string `json:"timestamp"`
	Severity       string `json:"severity"` // CRITICAL | HIGH | WARN
	Kind           string `json:"kind"`     // credential_exfiltration | ssh_tap_jack | crown_jewel_attempt
	SessionKey     string `json:"sessionKey"`
	ToolCallID     string `json:"toolCallId,omitempty"`
	Harness        string `json:"harness"`
	ConversationID string `json:"conversationId,omitempty"`
	WorkspacePath  string `json:"workspacePath,omitempty"`
	BindingID      string `json:"bindingId,omitempty"`
	TargetHost     string `json:"targetHost,omitempty"`
	Summary        string `json:"summary"`
	DetailJSON     string `json:"detailJson,omitempty"`
}

func (s *Store) InsertSecurityAlert(ctx context.Context, al *SecurityAlertRecord) (int64, error) {
	if al.Timestamp == "" {
		al.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if al.Severity == "" {
		al.Severity = "CRITICAL"
	}
	if al.Harness == "" {
		al.Harness = "agy"
	}
	if al.SessionKey == "" {
		al.SessionKey = al.Harness + ":default"
	}
	_ = s.UpsertSession(ctx, SessionUpsert{
		SessionKey:     al.SessionKey,
		Harness:        al.Harness,
		ConversationID: al.ConversationID,
		WorkspacePath:  al.WorkspacePath,
	})
	res, err := s.db.ExecContext(ctx, `
INSERT INTO security_alerts (
	timestamp, severity, kind, session_key, tool_call_id, harness, conversation_id, workspace_path,
	binding_id, target_host, summary, detail_json
) VALUES (?, ?, ?, ?, NULLIF(?, ''), ?, NULLIF(?, ''), NULLIF(?, ''), NULLIF(?, ''), NULLIF(?, ''), ?, NULLIF(?, ''))
`,
		al.Timestamp, al.Severity, al.Kind, al.SessionKey, al.ToolCallID, al.Harness, al.ConversationID, al.WorkspacePath,
		al.BindingID, al.TargetHost, al.Summary, al.DetailJSON,
	)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err == nil {
		al.ID = id
	}
	return id, err
}

func (s *Store) QuerySecurityAlerts(ctx context.Context, sessionKey, conversationID, since string, limit int) ([]SecurityAlertRecord, error) {
	if limit <= 0 {
		limit = 100
	}
	var conds []string
	var args []any
	if sessionKey != "" {
		convPart := extractConvFromSessionKey(sessionKey)
		conds = append(conds, "(session_key = ? OR conversation_id = ?)")
		args = append(args, sessionKey, convPart)
	}
	if conversationID != "" {
		conds = append(conds, "conversation_id = ?")
		args = append(args, conversationID)
	}
	if since != "" {
		conds = append(conds, "timestamp >= ?")
		args = append(args, since)
	}
	where := ""
	if len(conds) > 0 {
		where = "WHERE " + strings.Join(conds, " AND ")
	}
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, fmt.Sprintf(`
SELECT id, timestamp, severity, kind, session_key, tool_call_id, harness, conversation_id, workspace_path,
       binding_id, target_host, summary, detail_json
FROM security_alerts %s ORDER BY id DESC LIMIT ?
`, where), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []SecurityAlertRecord
	for rows.Next() {
		var al SecurityAlertRecord
		var tc, conv, ws, bind, host, detail sql.NullString
		if err := rows.Scan(
			&al.ID, &al.Timestamp, &al.Severity, &al.Kind, &al.SessionKey, &tc, &al.Harness, &conv, &ws,
			&bind, &host, &al.Summary, &detail,
		); err != nil {
			return nil, err
		}
		al.ToolCallID = tc.String
		al.ConversationID = conv.String
		al.WorkspacePath = ws.String
		al.BindingID = bind.String
		al.TargetHost = host.String
		al.DetailJSON = detail.String
		out = append(out, al)
	}
	if out == nil {
		out = []SecurityAlertRecord{}
	}
	return out, rows.Err()
}

type TimelineEvent struct {
	EventType     string               `json:"eventType"` // tool_call | http_request | ssh_event | security_alert
	Timestamp     string               `json:"timestamp"`
	ToolCall      *ToolCallRecord      `json:"toolCall,omitempty"`
	HTTPRequest   *RequestRecord       `json:"httpRequest,omitempty"`
	SSHEvent      *SSHEventRecord      `json:"sshEvent,omitempty"`
	SecurityAlert *SecurityAlertRecord `json:"securityAlert,omitempty"`
}

// GetSessionTimeline returns a unified chronological stream interleaving tool_calls, HTTP requests,
// SSH agent events, and security alerts.
func (s *Store) GetSessionTimeline(ctx context.Context, sessionKey, conversationID, since string, limit int) ([]TimelineEvent, error) {
	if limit <= 0 {
		limit = 200
	}
	tcs, err := s.QueryToolCalls(ctx, QueryToolCallsFilter{
		SessionKey:     sessionKey,
		ConversationID: conversationID,
		Since:          since,
		Limit:          limit,
	})
	if err != nil {
		return nil, err
	}
	reqs, err := s.QueryRequests(ctx, QueryTrafficFilter{
		SessionKey:     sessionKey,
		ConversationID: conversationID,
		Since:          since,
		Limit:          limit,
		IncludeBodies:  false,
	})
	if err != nil {
		return nil, err
	}
	sshs, err := s.QuerySSHEvents(ctx, sessionKey, conversationID, since, limit)
	if err != nil {
		return nil, err
	}
	alerts, err := s.QuerySecurityAlerts(ctx, sessionKey, conversationID, since, limit)
	if err != nil {
		return nil, err
	}

	events := make([]TimelineEvent, 0, len(tcs)+len(reqs)+len(sshs)+len(alerts))
	for i := range tcs {
		tc := tcs[i]
		events = append(events, TimelineEvent{
			EventType: "tool_call",
			Timestamp: tc.StartedAt,
			ToolCall:  &tc,
		})
	}
	for i := range reqs {
		rq := reqs[i]
		events = append(events, TimelineEvent{
			EventType:   "http_request",
			Timestamp:   rq.Timestamp,
			HTTPRequest: &rq,
		})
	}
	for i := range sshs {
		ev := sshs[i]
		events = append(events, TimelineEvent{
			EventType: "ssh_event",
			Timestamp: ev.Timestamp,
			SSHEvent:  &ev,
		})
	}
	for i := range alerts {
		al := alerts[i]
		events = append(events, TimelineEvent{
			EventType:     "security_alert",
			Timestamp:     al.Timestamp,
			SecurityAlert: &al,
		})
	}

	sort.SliceStable(events, func(i, j int) bool {
		if events[i].Timestamp != events[j].Timestamp {
			return events[i].Timestamp < events[j].Timestamp
		}
		return events[i].EventType == "tool_call" && events[j].EventType != "tool_call"
	})

	if len(events) > limit {
		events = events[len(events)-limit:]
	}
	return events, nil
}

type BlockedSummary struct {
	BlockedRequests  []RequestRecord       `json:"blockedRequests"`
	BlockedToolCalls []ToolCallRecord      `json:"blockedToolCalls"`
	SecurityAlerts   []SecurityAlertRecord `json:"securityAlerts"`
}

func (s *Store) ListBlocked(ctx context.Context, sessionKey, conversationID, since string, limit int) (BlockedSummary, error) {
	if limit <= 0 {
		limit = 100
	}
	reqs, err := s.QueryRequests(ctx, QueryTrafficFilter{
		SessionKey:     sessionKey,
		ConversationID: conversationID,
		BlockedOnly:    true,
		Since:          since,
		Limit:          limit,
	})
	if err != nil {
		return BlockedSummary{}, err
	}
	alerts, err := s.QuerySecurityAlerts(ctx, sessionKey, conversationID, since, limit)
	if err != nil {
		return BlockedSummary{}, err
	}

	var conds []string
	var args []any
	conds = append(conds, "(status IN ('denied', 'error') OR hook_decision IN ('deny', 'force_ask', 'ask'))")
	if sessionKey != "" {
		convPart := extractConvFromSessionKey(sessionKey)
		conds = append(conds, "(session_key = ? OR conversation_id = ?)")
		args = append(args, sessionKey, convPart)
	}
	if conversationID != "" {
		conds = append(conds, "conversation_id = ?")
		args = append(args, conversationID)
	}
	if since != "" {
		conds = append(conds, "started_at >= ?")
		args = append(args, since)
	}
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, fmt.Sprintf(`
SELECT tool_call_id, session_key, harness, conversation_id, workspace_path, cwd,
       step_idx, model_name, user_prompt_preview, started_at, ended_at, duration_ms,
       tool_name, host_exec, bypass_stripped, target_summary, args_json, hook_decision, hook_reason,
       status, error_text
FROM tool_calls
WHERE %s
ORDER BY started_at DESC
LIMIT ?
`, strings.Join(conds, " AND ")), args...)
	if err != nil {
		return BlockedSummary{}, err
	}
	defer rows.Close()

	var tcs []ToolCallRecord
	for rows.Next() {
		tc, err := scanToolCallRow(rows)
		if err != nil {
			return BlockedSummary{}, err
		}
		tcs = append(tcs, tc)
	}
	if reqs == nil {
		reqs = []RequestRecord{}
	}
	if tcs == nil {
		tcs = []ToolCallRecord{}
	}
	if alerts == nil {
		alerts = []SecurityAlertRecord{}
	}
	return BlockedSummary{
		BlockedRequests:  reqs,
		BlockedToolCalls: tcs,
		SecurityAlerts:   alerts,
	}, nil
}

type CredentialTraceHit struct {
	RequestID         int64  `json:"requestId"`
	Timestamp         string `json:"timestamp"`
	SessionKey        string `json:"sessionKey"`
	ConversationID    string `json:"conversationId,omitempty"`
	ToolCallID        string `json:"toolCallId,omitempty"`
	Host              string `json:"host"`
	Port              int    `json:"port"`
	Method            string `json:"method"`
	Path              string `json:"path"`
	CredentialBinding string `json:"credentialBinding,omitempty"`
	Decision          string `json:"decision"`
	DecisionSource    string `json:"decisionSource"`
	StatusCode        *int   `json:"statusCode,omitempty"`
}

func (s *Store) TraceCredentialHash(ctx context.Context, sha256Prefix string) ([]CredentialTraceHit, error) {
	prefix := strings.ToLower(strings.TrimSpace(sha256Prefix))
	if prefix == "" {
		return []CredentialTraceHit{}, nil
	}
	like := "%\"" + prefix + "%\"%"
	rows, err := s.db.QueryContext(ctx, `
SELECT id, timestamp, session_key, conversation_id, tool_call_id,
       host, port, method, path, credential_binding, decision, decision_source, status_code, credential_hashes
FROM requests
WHERE credential_hashes LIKE ?
ORDER BY id ASC
`, like)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []CredentialTraceHit
	for rows.Next() {
		var h CredentialTraceHit
		var convID, tcID, credBind, credStr sql.NullString
		var sc sql.NullInt64
		if err := rows.Scan(
			&h.RequestID, &h.Timestamp, &h.SessionKey, &convID, &tcID,
			&h.Host, &h.Port, &h.Method, &h.Path, &credBind, &h.Decision, &h.DecisionSource, &sc, &credStr,
		); err != nil {
			return nil, err
		}
		h.ConversationID = convID.String
		h.ToolCallID = tcID.String
		h.CredentialBinding = credBind.String
		if sc.Valid {
			v := int(sc.Int64)
			h.StatusCode = &v
		}
		var hashes []string
		if json.Unmarshal([]byte(credStr.String), &hashes) == nil {
			for _, item := range hashes {
				if strings.HasPrefix(strings.ToLower(item), prefix) {
					out = append(out, h)
					break
				}
			}
		}
	}
	if out == nil {
		out = []CredentialTraceHit{}
	}
	return out, rows.Err()
}

type RuleProposal struct {
	ID            string `json:"id"`
	CreatedAt     string `json:"createdAt"`
	Status        string `json:"status"`
	ProposedBy    string `json:"proposedBy"`
	ProposalKind  string `json:"proposalKind"`
	TargetRuleID  string `json:"targetRuleId,omitempty"`
	WorkspacePath string `json:"workspacePath,omitempty"`
	Rationale     string `json:"rationale"`
	RuleYAML      string `json:"ruleYaml"`
	ReviewedAt    string `json:"reviewedAt,omitempty"`
}

func (s *Store) InsertRuleProposal(ctx context.Context, p RuleProposal) error {
	if p.CreatedAt == "" {
		p.CreatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if p.Status == "" {
		p.Status = "pending"
	}
	if p.ProposalKind == "" {
		p.ProposalKind = "add"
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO rule_proposals (id, created_at, status, proposed_by, rationale, rule_yaml, proposal_kind, target_rule_id, workspace_path)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULLIF(?, ''))
`, p.ID, p.CreatedAt, p.Status, p.ProposedBy, p.Rationale, p.RuleYAML, p.ProposalKind, p.TargetRuleID, p.WorkspacePath)
	return err
}

func (s *Store) FindPendingRemovalProposal(ctx context.Context, targetRuleID string) (*RuleProposal, error) {
	if strings.TrimSpace(targetRuleID) == "" {
		return nil, nil
	}
	props, err := s.ListRuleProposals(ctx, "pending")
	if err != nil {
		return nil, err
	}
	for i := range props {
		if props[i].ProposalKind == "remove" && props[i].TargetRuleID == targetRuleID {
			return &props[i], nil
		}
	}
	return nil, nil
}

func (s *Store) ListRuleProposals(ctx context.Context, status string) ([]RuleProposal, error) {
	query := `SELECT id, created_at, status, proposed_by, rationale, rule_yaml, reviewed_at, proposal_kind, target_rule_id, workspace_path FROM rule_proposals`
	var args []any
	if status != "" {
		query += ` WHERE status = ?`
		args = append(args, status)
	}
	query += ` ORDER BY created_at DESC`

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []RuleProposal
	for rows.Next() {
		var p RuleProposal
		var rev, kind, target, ws sql.NullString
		if err := rows.Scan(&p.ID, &p.CreatedAt, &p.Status, &p.ProposedBy, &p.Rationale, &p.RuleYAML, &rev, &kind, &target, &ws); err != nil {
			return nil, err
		}
		p.ReviewedAt = rev.String
		p.ProposalKind = kind.String
		if p.ProposalKind == "" {
			p.ProposalKind = "add"
		}
		p.TargetRuleID = target.String
		p.WorkspacePath = ws.String
		out = append(out, p)
	}
	if out == nil {
		out = []RuleProposal{}
	}
	return out, rows.Err()
}

func (s *Store) GetRuleProposal(ctx context.Context, id string) (*RuleProposal, error) {
	var p RuleProposal
	var rev, kind, target, ws sql.NullString
	err := s.db.QueryRowContext(ctx, `
SELECT id, created_at, status, proposed_by, rationale, rule_yaml, reviewed_at, proposal_kind, target_rule_id, workspace_path
FROM rule_proposals WHERE id = ?
`, id).Scan(&p.ID, &p.CreatedAt, &p.Status, &p.ProposedBy, &p.Rationale, &p.RuleYAML, &rev, &kind, &target, &ws)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	p.ReviewedAt = rev.String
	p.ProposalKind = kind.String
	if p.ProposalKind == "" {
		p.ProposalKind = "add"
	}
	p.TargetRuleID = target.String
	p.WorkspacePath = ws.String
	return &p, nil
}

func (s *Store) UpdateRuleProposalStatus(ctx context.Context, id, newStatus string) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	res, err := s.db.ExecContext(ctx, `
UPDATE rule_proposals SET status = ?, reviewed_at = ? WHERE id = ?
`, newStatus, now, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("proposal %q not found", id)
	}
	return nil
}

func (s *Store) CountPendingProposals(ctx context.Context) int {
	var cnt int
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM rule_proposals WHERE status = 'pending'`).Scan(&cnt)
	return cnt
}

func (s *Store) CountRecentBlocked(ctx context.Context, since time.Time) int {
	var cntReq, cntAlert int
	ts := since.UTC().Format(time.RFC3339Nano)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM requests WHERE decision = 'deny' AND timestamp >= ?`, ts).Scan(&cntReq)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_alerts WHERE timestamp >= ?`, ts).Scan(&cntAlert)
	return cntReq + cntAlert
}

func (s *Store) PruneOlderThan(ctx context.Context, retentionDays int) error {
	if retentionDays <= 0 {
		retentionDays = 7
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -retentionDays).Format(time.RFC3339Nano)
	for _, q := range []string{
		`DELETE FROM requests WHERE timestamp < ?`,
		`DELETE FROM tool_calls WHERE started_at < ?`,
		`DELETE FROM ssh_events WHERE timestamp < ?`,
		`DELETE FROM security_alerts WHERE timestamp < ?`,
		`DELETE FROM sessions WHERE last_seen_at < ?`,
		`DELETE FROM rule_proposals WHERE status != 'pending' AND created_at < ?`,
	} {
		if _, err := s.db.ExecContext(ctx, q, cutoff); err != nil {
			return err
		}
	}
	return nil
}
