package approval

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bgeesaman/cagey/internal/paths"
	"github.com/bgeesaman/cagey/internal/trust"
)

type ResolveAction string

const (
	ActionAllowProject     ResolveAction = "allow_project"
	ActionAllowHostSession ResolveAction = "allow_host_session"
	ActionAllowGetSession  ResolveAction = "allow_get_session"
	ActionAllowOnce        ResolveAction = "allow_once"
	ActionDenyOnce         ResolveAction = "deny_once"
	ActionCustomRule       ResolveAction = "custom_rule"
)

type Resolution struct {
	Action     ResolveAction `json:"action"`
	CustomRule *trust.Rule   `json:"rule,omitempty"`
}

// PromptKind differentiates L7 HTTP popups from synchronous tool/MCP/SSH/git-push prompts (Codex & headless omp/pi).
type PromptKind string

const (
	KindHTTPRequest PromptKind = "http_request"
	KindToolRequest PromptKind = "tool_request"
	KindMCPTool     PromptKind = "mcp_tool"
	KindSSHConnect  PromptKind = "ssh_connect"
	KindGitPush     PromptKind = "git_push"
)

type PromptRequest struct {
	Kind               PromptKind
	Harness            string
	SessionKey         string
	SessionDisplayName string
	ConversationID     string
	ToolCallID         string
	WorkspacePath      string
	PID                int
	Binary             string
	Argv               []string
	Scheme             string
	Method             string
	Methods            []string
	Host               string
	Hosts              []string
	Port               int
	Path               string
	ToolName           string
	Summary            string
	Rationale          string
	GitContext         string
	RedactedHeaders    map[string][]string
	EvalInput          trust.EvalInput
}

type PendingSnapshot struct {
	RequestID          string              `json:"requestId"`
	Kind               PromptKind          `json:"kind"`
	Active             bool                `json:"active"`
	WaiterCount        int                 `json:"waiterCount"`
	CreatedAt          string              `json:"createdAt"`
	ExpiresAt          string              `json:"expiresAt,omitempty"`
	RemainingSeconds   int                 `json:"remainingSeconds"`
	Harness            string              `json:"harness"`
	SessionKey         string              `json:"sessionKey"`
	SessionDisplayName string              `json:"sessionDisplayName"`
	ConversationID     string              `json:"conversationId,omitempty"`
	WorkspacePath      string              `json:"workspacePath,omitempty"`
	PID                int                 `json:"pid,omitempty"`
	Binary             string              `json:"binary,omitempty"`
	Argv               []string            `json:"argv,omitempty"`
	Scheme             string              `json:"scheme,omitempty"`
	Method             string              `json:"method,omitempty"`
	Methods            []string            `json:"methods,omitempty"`
	Host               string              `json:"host,omitempty"`
	Hosts              []string            `json:"hosts,omitempty"`
	Port               int                 `json:"port,omitempty"`
	Path               string              `json:"path,omitempty"`
	ToolName           string              `json:"toolName,omitempty"`
	Summary            string              `json:"summary,omitempty"`
	Rationale          string              `json:"rationale,omitempty"`
	GitContext         string              `json:"gitContext,omitempty"`
	RedactedHeaders    map[string][]string `json:"redactedHeaders,omitempty"`
}

type outcomeKind int

const (
	outcomeUnresolved outcomeKind = iota
	outcomeReevaluate
	outcomeAllowPrimaryOnce
	outcomeAllowProject
	outcomeDeny
	outcomeTimeout
)

type flight struct {
	id             string
	coalesceKey    string
	req            PromptRequest
	createdAt      time.Time
	callerDeadline time.Time
	active         bool
	expiresAt      time.Time
	timer          *time.Timer
	waiters        int
	doneCh         chan struct{}

	outcome      outcomeKind
	promptSource string
	customRule   *trust.Rule
}

type preToolTicket struct {
	Key       string
	ExpiresAt time.Time
}

type EventCallbacks struct {
	OnApprovalRequested func(snap PendingSnapshot)
	OnApprovalDismissed func(requestID string, resolvedBy string)
}

type Manager struct {
	mu          sync.Mutex
	trustEng    *trust.Engine
	timeout     time.Duration
	toolTimeout time.Duration
	cb          EventCallbacks

	seq       atomic.Uint64
	coalesced map[string]*flight
	byID      map[string]*flight
	queue     []*flight
	active    *flight
	tickets   map[string]preToolTicket
	closed    bool
}

func NewManager(trustEng *trust.Engine, timeout time.Duration, cb EventCallbacks) *Manager {
	if timeout <= 0 {
		timeout = 25 * time.Second
	}
	return &Manager{
		trustEng:    trustEng,
		timeout:     timeout,
		toolTimeout: timeout,
		cb:          cb,
		coalesced:   make(map[string]*flight),
		byID:        make(map[string]*flight),
		tickets:     make(map[string]preToolTicket),
	}
}

// SetToolTimeout configures a separate (typically longer) approval timeout for
// interactive tool, MCP, git push, and host-command prompts vs L7 HTTP proxy prompts.
func (m *Manager) SetToolTimeout(d time.Duration) {
	if d <= 0 {
		return
	}
	m.mu.Lock()
	m.toolTimeout = d
	m.mu.Unlock()
}

func (m *Manager) Close() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	var toClose []*flight
	for _, f := range m.byID {
		if f.timer != nil {
			f.timer.Stop()
		}
		f.outcome = outcomeTimeout
		f.promptSource = "prompt:shutdown"
		toClose = append(toClose, f)
	}
	m.coalesced = make(map[string]*flight)
	m.byID = make(map[string]*flight)
	m.queue = nil
	m.active = nil
	m.tickets = make(map[string]preToolTicket)
	m.mu.Unlock()

	for _, f := range toClose {
		close(f.doneCh)
	}
}

// RegisterPreToolTicket registers a short-TTL two-stage confirmation ticket issued by `cagey hook`
// right before returning `force_ask` (agy) or `ask` (claude) on a `request_*` tool call.
func (m *Manager) RegisterPreToolTicket(sessionID, toolName, argsHash string, ttl time.Duration) {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	key := ticketKey(sessionID, toolName, argsHash)
	now := time.Now().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, t := range m.tickets {
		if now.After(t.ExpiresAt) {
			delete(m.tickets, k)
		}
	}
	m.tickets[key] = preToolTicket{
		Key:       key,
		ExpiresAt: now.Add(ttl),
	}
}

// ConsumePreToolTicket atomically verifies and consumes a single-use two-stage confirmation ticket,
// purging any sibling alias keys for the same (toolName, argsHash) so it can never be reused.
func (m *Manager) ConsumePreToolTicket(sessionID, toolName, argsHash string) bool {
	key := ticketKey(sessionID, toolName, argsHash)
	suffix := "\x00" + strings.ToLower(strings.TrimSpace(toolName)) + "\x00" + strings.TrimSpace(argsHash)
	now := time.Now().UTC()
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tickets[key]
	if !ok {
		return false
	}
	for k := range m.tickets {
		if strings.HasSuffix(k, suffix) {
			delete(m.tickets, k)
		}
	}
	return now.Before(t.ExpiresAt)
}

func ticketKey(sessionID, toolName, argsHash string) string {
	return strings.TrimSpace(sessionID) + "\x00" + strings.ToLower(strings.TrimSpace(toolName)) + "\x00" + strings.TrimSpace(argsHash)
}

// RequestGenericApproval prompts synchronously via cagey-ui / CLI for non-L7 prompts (request_*, MCP, SSH, git push).
func (m *Manager) RequestGenericApproval(ctx context.Context, req PromptRequest) (approved bool, action ResolveAction, source string) {
	ok, act, _, src := m.RequestGenericApprovalWithRule(ctx, req)
	return ok, act, src
}

// RequestGenericApprovalWithRule prompts synchronously via cagey-ui / CLI and also returns any operator-customized L7 Rule override.
func (m *Manager) RequestGenericApprovalWithRule(ctx context.Context, req PromptRequest) (approved bool, action ResolveAction, customRule *trust.Rule, source string) {
	if req.Kind == "" {
		req.Kind = KindToolRequest
	}
	if m.trustEng != nil {
		if locked, src := m.trustEng.IsLockedDown(req.WorkspacePath); locked {
			return false, ActionDenyOnce, nil, src
		}
	}
	f, _, err := m.joinOrCreateFlight(ctx, req)
	if err != nil {
		return false, ActionDenyOnce, nil, "prompt:shutdown"
	}

	select {
	case <-ctx.Done():
		m.leaveFlightOnCancel(f)
		return false, ActionDenyOnce, nil, "client:canceled"
	case <-f.doneCh:
	}

	switch f.outcome {
	case outcomeAllowProject:
		return true, ActionAllowProject, f.customRule, f.promptSource
	case outcomeAllowPrimaryOnce, outcomeReevaluate:
		return true, ActionAllowOnce, f.customRule, f.promptSource
	default:
		src := f.promptSource
		if src == "" {
			src = "prompt:deny"
		}
		return false, ActionDenyOnce, f.customRule, src
	}
}

// RequestHTTPApproval handles `"learning"` mode L7 requests with singleflight coalescing on (sessionKey, host).
func (m *Manager) RequestHTTPApproval(ctx context.Context, req PromptRequest) trust.EvalDecision {
	req.Kind = KindHTTPRequest
	const maxRounds = 3
	for round := 0; round < maxRounds; round++ {
		dec := m.trustEng.EvaluateL7(req.EvalInput)
		if dec.Action != trust.ActionAsk {
			return dec
		}

		f, isPrimary, err := m.joinOrCreateFlight(ctx, req)
		if err != nil {
			return trust.EvalDecision{
				Action:         trust.ActionDeny,
				DecisionSource: "prompt:shutdown",
			}
		}

		select {
		case <-ctx.Done():
			m.leaveFlightOnCancel(f)
			return trust.EvalDecision{
				Action:         trust.ActionDeny,
				DecisionSource: "client:canceled",
			}
		case <-f.doneCh:
		}

		switch f.outcome {
		case outcomeAllowPrimaryOnce:
			if isPrimary {
				return trust.EvalDecision{
					Action:         trust.ActionAllow,
					DecisionSource: "prompt:allow_once",
				}
			}
			continue

		case outcomeReevaluate, outcomeAllowProject:
			reDec := m.trustEng.EvaluateL7(req.EvalInput)
			if reDec.Action != trust.ActionAsk {
				if f.promptSource != "" && strings.HasPrefix(reDec.DecisionSource, "rule:eph-") {
					reDec.DecisionSource = f.promptSource
				}
				return reDec
			}
			if f.promptSource == "prompt:custom_rule" {
				return trust.EvalDecision{
					Action:         trust.ActionDeny,
					DecisionSource: "prompt:custom_rule_unmatched",
				}
			}
			continue

		case outcomeTimeout:
			src := f.promptSource
			if src == "" {
				src = "prompt:timeout"
			}
			return trust.EvalDecision{
				Action:         trust.ActionDeny,
				DecisionSource: src,
			}

		default:
			return trust.EvalDecision{
				Action:         trust.ActionDeny,
				DecisionSource: "prompt:deny",
			}
		}
	}
	return trust.EvalDecision{
		Action:         trust.ActionDeny,
		DecisionSource: "prompt:deny",
	}
}

func (m *Manager) joinOrCreateFlight(ctx context.Context, req PromptRequest) (*flight, bool, error) {
	coalesceDiscriminator := strings.ToLower(req.Host)
	if req.Kind != KindHTTPRequest {
		coalesceDiscriminator = string(req.Kind) + ":" + req.ToolName + ":" + req.Summary
	}
	key := req.SessionKey + "\x00" + coalesceDiscriminator
	dl, hasDL := ctx.Deadline()
	if hasDL {
		dl = dl.UTC()
	}

	var activatedSnap *PendingSnapshot
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, false, errors.New("approval manager closed")
	}
	if existing, ok := m.coalesced[key]; ok {
		existing.waiters++
		if !hasDL {
			existing.callerDeadline = time.Time{}
		} else if !existing.callerDeadline.IsZero() && dl.After(existing.callerDeadline) {
			existing.callerDeadline = dl
		}
		m.mu.Unlock()
		return existing, false, nil
	}

	id := fmt.Sprintf("req-%d", m.seq.Add(1))
	f := &flight{
		id:             id,
		coalesceKey:    key,
		req:            req,
		createdAt:      time.Now().UTC(),
		callerDeadline: dl,
		waiters:        1,
		doneCh:         make(chan struct{}),
	}
	m.coalesced[key] = f
	m.byID[id] = f
	if m.active == nil {
		snap := m.activateLocked(f)
		activatedSnap = &snap
	} else {
		m.queue = append(m.queue, f)
	}
	cb := m.cb.OnApprovalRequested
	m.mu.Unlock()

	if activatedSnap != nil && cb != nil {
		cb(*activatedSnap)
	}
	return f, true, nil
}

func (m *Manager) activateLocked(f *flight) PendingSnapshot {
	now := time.Now().UTC()
	ttl := m.timeout
	if f.req.Kind != "" && f.req.Kind != KindHTTPRequest && m.toolTimeout > 0 {
		ttl = m.toolTimeout
	}
	if !f.callerDeadline.IsZero() {
		if rem := f.callerDeadline.Sub(now); rem < ttl {
			if rem < time.Millisecond {
				rem = time.Millisecond
			}
			ttl = rem
		}
	}
	f.active = true
	f.expiresAt = now.Add(ttl)
	m.active = f
	id := f.id
	f.timer = time.AfterFunc(ttl, func() {
		m.handleTimeout(id)
	})
	return snapshotFlightLocked(f, now)
}

func (m *Manager) leaveFlightOnCancel(f *flight) {
	var dismissedID string
	var nextSnap *PendingSnapshot

	m.mu.Lock()
	if _, stillPending := m.byID[f.id]; !stillPending {
		m.mu.Unlock()
		return
	}
	f.waiters--
	if f.waiters <= 0 {
		dismissedID = f.id
		nextSnap = m.finishFlightLocked(f, outcomeDeny, "client:canceled")
	}
	onDismiss := m.cb.OnApprovalDismissed
	onReq := m.cb.OnApprovalRequested
	m.mu.Unlock()

	if dismissedID != "" && onDismiss != nil {
		onDismiss(dismissedID, "client_canceled")
	}
	if nextSnap != nil && onReq != nil {
		onReq(*nextSnap)
	}
}

func (m *Manager) handleTimeout(requestID string) {
	m.mu.Lock()
	f, ok := m.byID[requestID]
	if !ok {
		m.mu.Unlock()
		return
	}
	nextSnap := m.finishFlightLocked(f, outcomeTimeout, "prompt:timeout")
	onDismiss := m.cb.OnApprovalDismissed
	onReq := m.cb.OnApprovalRequested
	m.mu.Unlock()

	if onDismiss != nil {
		onDismiss(requestID, "timeout")
	}
	if nextSnap != nil && onReq != nil {
		onReq(*nextSnap)
	}
}

func (m *Manager) Resolve(requestID string, res Resolution, resolvedBy string) error {
	m.mu.Lock()
	f, ok := m.byID[requestID]
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("pending request %q not found (already resolved or timed out)", requestID)
	}
	reqCopy := f.req
	m.mu.Unlock()

	var kind outcomeKind
	var promptSrc string
	var savedCustomRule *trust.Rule
	if res.CustomRule != nil {
		cp := *res.CustomRule
		savedCustomRule = &cp
	}

	if reqCopy.Kind != KindHTTPRequest {
		switch res.Action {
		case ActionAllowProject, ActionAllowHostSession, ActionAllowGetSession:
			if savedCustomRule != nil && savedCustomRule.Action == trust.ActionDeny {
				kind = outcomeDeny
				promptSrc = "prompt:custom_rule_deny"
			} else {
				kind = outcomeAllowProject
				promptSrc = "prompt:allow_project"
			}
		case ActionAllowOnce:
			if savedCustomRule != nil && savedCustomRule.Action == trust.ActionDeny {
				kind = outcomeDeny
				promptSrc = "prompt:custom_rule_deny"
			} else {
				kind = outcomeAllowPrimaryOnce
				promptSrc = "prompt:allow_once"
			}
		case ActionCustomRule:
			if savedCustomRule != nil && savedCustomRule.Action == trust.ActionDeny {
				kind = outcomeDeny
				promptSrc = "prompt:custom_rule_deny"
			} else if savedCustomRule != nil && (savedCustomRule.Scope.Type == trust.ScopeSession || savedCustomRule.Scope.Type == trust.ScopeOnce) {
				kind = outcomeAllowPrimaryOnce
				promptSrc = "prompt:custom_rule_session"
			} else {
				kind = outcomeAllowProject
				promptSrc = "prompt:custom_rule_project"
			}
		case ActionDenyOnce:
			kind = outcomeDeny
			promptSrc = "prompt:deny"
		default:
			return fmt.Errorf("unsupported resolution action %q for %s prompt", res.Action, reqCopy.Kind)
		}
	} else {
		switch res.Action {
		case ActionAllowProject:
			if strings.TrimSpace(reqCopy.WorkspacePath) != "" {
				_, err := m.trustEng.AddProjectNetworkRule(reqCopy.WorkspacePath, trust.Rule{
					Action: trust.ActionAllow,
					Match: trust.RuleMatch{
						Host: reqCopy.Host,
					},
					Rationale:        "approved via interactive popup",
					SourceToolCallID: reqCopy.ToolCallID,
					SourceSessionKey: reqCopy.SessionKey,
				})
				if err != nil {
					return err
				}
				kind = outcomeAllowProject
				promptSrc = "prompt:allow_project"
			} else {
				_, err := m.trustEng.AddEphemeralRule(trust.Rule{
					Action: trust.ActionAllow,
					Scope: trust.RuleScope{
						Type:       trust.ScopeSession,
						SessionKey: reqCopy.SessionKey,
					},
					Match:            trust.RuleMatch{Host: reqCopy.Host},
					SourceToolCallID: reqCopy.ToolCallID,
					SourceSessionKey: reqCopy.SessionKey,
				})
				if err != nil {
					return err
				}
				kind = outcomeReevaluate
				promptSrc = "prompt:allow_session"
			}

		case ActionAllowHostSession:
			_, err := m.trustEng.AddEphemeralRule(trust.Rule{
				Action: trust.ActionAllow,
				Scope: trust.RuleScope{
					Type:       trust.ScopeSession,
					Workspace:  reqCopy.WorkspacePath,
					SessionKey: reqCopy.SessionKey,
				},
				Match:            trust.RuleMatch{Host: reqCopy.Host},
				SourceToolCallID: reqCopy.ToolCallID,
				SourceSessionKey: reqCopy.SessionKey,
			})
			if err != nil {
				return err
			}
			kind = outcomeReevaluate
			promptSrc = "prompt:allow_session"

		case ActionAllowGetSession:
			_, err := m.trustEng.AddEphemeralRule(trust.Rule{
				Action: trust.ActionAllow,
				Scope: trust.RuleScope{
					Type:       trust.ScopeSession,
					Workspace:  reqCopy.WorkspacePath,
					SessionKey: reqCopy.SessionKey,
				},
				Match: trust.RuleMatch{
					Host:    reqCopy.Host,
					Methods: []string{"GET", "HEAD"},
				},
				SourceToolCallID: reqCopy.ToolCallID,
				SourceSessionKey: reqCopy.SessionKey,
			})
			if err != nil {
				return err
			}
			kind = outcomeReevaluate
			promptSrc = "prompt:allow_get_session"

		case ActionAllowOnce:
			kind = outcomeAllowPrimaryOnce
			promptSrc = "prompt:allow_once"

		case ActionDenyOnce:
			kind = outcomeDeny
			promptSrc = "prompt:deny"

		case ActionCustomRule:
			if res.CustomRule == nil {
				return errors.New("custom_rule requires rule payload")
			}
			rule := *res.CustomRule
			if rule.SourceToolCallID == "" {
				rule.SourceToolCallID = reqCopy.ToolCallID
			}
			if rule.SourceSessionKey == "" {
				rule.SourceSessionKey = reqCopy.SessionKey
			}
			switch rule.Scope.Type {
			case trust.ScopeSession, trust.ScopeOnce:
				if rule.Scope.SessionKey == "" {
					rule.Scope.SessionKey = reqCopy.SessionKey
				}
				if rule.Scope.Workspace == "" && reqCopy.WorkspacePath != "" {
					rule.Scope.Workspace = reqCopy.WorkspacePath
				}
				if _, err := m.trustEng.AddEphemeralRule(rule); err != nil {
					return err
				}
			default:
				// Never promote interactive approvals to global automatically — default to workspace!
				if rule.Scope.Type == "" || rule.Scope.Type == trust.ScopeGlobal {
					if reqCopy.WorkspacePath != "" {
						rule.Scope.Type = trust.ScopeWorkspace
						rule.Scope.Workspace = reqCopy.WorkspacePath
					}
				}
				if rule.Scope.Type == trust.ScopeWorkspace && rule.Scope.Workspace == "" {
					rule.Scope.Workspace = reqCopy.WorkspacePath
				}
				if _, err := m.trustEng.AddPersistentRule(rule); err != nil {
					return err
				}
			}
			kind = outcomeReevaluate
			promptSrc = "prompt:custom_rule"

		default:
			return fmt.Errorf("unknown resolution action %q", res.Action)
		}
	}

	m.mu.Lock()
	f2, stillThere := m.byID[requestID]
	if !stillThere {
		m.mu.Unlock()
		return fmt.Errorf("pending request %q already resolved", requestID)
	}
	f2.customRule = savedCustomRule
	nextSnap := m.finishFlightLocked(f2, kind, promptSrc)
	onDismiss := m.cb.OnApprovalDismissed
	onReq := m.cb.OnApprovalRequested
	m.mu.Unlock()

	if onDismiss != nil {
		onDismiss(requestID, resolvedBy)
	}
	if nextSnap != nil && onReq != nil {
		onReq(*nextSnap)
	}
	return nil
}

// DenyPendingForLockdown immediately denies and dismisses pending/queued approval flights in scope.
// Pass workspacePath == "" for global lockdown, or a project directory for project lockdown (matching subfolders too).
func (m *Manager) DenyPendingForLockdown(workspacePath string) {
	canon := ""
	promptSrc := "mode:global-lockdown"
	resolvedBy := "global_lockdown"
	if strings.TrimSpace(workspacePath) != "" {
		canon = paths.RealPathClean(workspacePath)
		promptSrc = "mode:project-lockdown"
		resolvedBy = "project_lockdown"
	}

	matchesScope := func(reqWS string) bool {
		if canon == "" {
			return true
		}
		cleanReq := paths.RealPathClean(reqWS)
		if cleanReq == "" {
			return false
		}
		return cleanReq == canon || strings.HasPrefix(cleanReq, canon+string(filepath.Separator))
	}

	var dismissedIDs []string
	var nextSnap *PendingSnapshot

	m.mu.Lock()
	var targets []*flight
	if m.active != nil && matchesScope(m.active.req.WorkspacePath) {
		targets = append(targets, m.active)
	}
	for _, q := range m.queue {
		if matchesScope(q.req.WorkspacePath) {
			targets = append(targets, q)
		}
	}
	// Remove queued targets before finishing active so activateLocked doesn't promote a locked queued flight.
	for _, f := range targets {
		if f != m.active {
			_ = m.finishFlightLocked(f, outcomeDeny, promptSrc)
			dismissedIDs = append(dismissedIDs, f.id)
		}
	}
	for _, f := range targets {
		if f == m.active {
			nextSnap = m.finishFlightLocked(f, outcomeDeny, promptSrc)
			dismissedIDs = append(dismissedIDs, f.id)
		}
	}
	onDismiss := m.cb.OnApprovalDismissed
	onReq := m.cb.OnApprovalRequested
	m.mu.Unlock()

	if onDismiss != nil {
		for _, id := range dismissedIDs {
			onDismiss(id, resolvedBy)
		}
	}
	if nextSnap != nil && onReq != nil {
		onReq(*nextSnap)
	}
}

func (m *Manager) finishFlightLocked(f *flight, kind outcomeKind, promptSrc string) *PendingSnapshot {
	if f.timer != nil {
		f.timer.Stop()
	}
	delete(m.byID, f.id)
	delete(m.coalesced, f.coalesceKey)

	f.outcome = kind
	f.promptSource = promptSrc
	close(f.doneCh)

	if m.active == f {
		m.active = nil
		if len(m.queue) > 0 {
			next := m.queue[0]
			m.queue = m.queue[1:]
			snap := m.activateLocked(next)
			return &snap
		}
	} else {
		for i, q := range m.queue {
			if q == f {
				m.queue = append(m.queue[:i], m.queue[i+1:]...)
				break
			}
		}
	}
	return nil
}

func (m *Manager) ActivePending() *PendingSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active == nil {
		return nil
	}
	snap := snapshotFlightLocked(m.active, time.Now().UTC())
	return &snap
}

func (m *Manager) ListPending() []PendingSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	var out []PendingSnapshot
	if m.active != nil {
		out = append(out, snapshotFlightLocked(m.active, now))
	}
	for _, q := range m.queue {
		out = append(out, snapshotFlightLocked(q, now))
	}
	if out == nil {
		out = []PendingSnapshot{}
	}
	return out
}

func snapshotFlightLocked(f *flight, now time.Time) PendingSnapshot {
	var expStr string
	remSec := 0
	if f.active && !f.expiresAt.IsZero() {
		expStr = f.expiresAt.UTC().Format(time.RFC3339Nano)
		rem := int(f.expiresAt.Sub(now).Round(time.Second).Seconds())
		if rem < 0 {
			rem = 0
		}
		remSec = rem
	}
	kind := f.req.Kind
	if kind == "" {
		kind = KindHTTPRequest
	}
	return PendingSnapshot{
		RequestID:          f.id,
		Kind:               kind,
		Active:             f.active,
		WaiterCount:        f.waiters,
		CreatedAt:          f.createdAt.UTC().Format(time.RFC3339Nano),
		ExpiresAt:          expStr,
		RemainingSeconds:   remSec,
		Harness:            f.req.Harness,
		SessionKey:         f.req.SessionKey,
		SessionDisplayName: f.req.SessionDisplayName,
		ConversationID:     f.req.ConversationID,
		WorkspacePath:      f.req.WorkspacePath,
		PID:                f.req.PID,
		Binary:             f.req.Binary,
		Argv:               append([]string(nil), f.req.Argv...),
		Scheme:             f.req.Scheme,
		Method:             f.req.Method,
		Methods:            append([]string(nil), f.req.Methods...),
		Host:               f.req.Host,
		Hosts:              append([]string(nil), f.req.Hosts...),
		Port:               f.req.Port,
		Path:               f.req.Path,
		ToolName:           f.req.ToolName,
		Summary:            f.req.Summary,
		Rationale:          f.req.Rationale,
		GitContext:         f.req.GitContext,
		RedactedHeaders:    f.req.RedactedHeaders,
	}
}
