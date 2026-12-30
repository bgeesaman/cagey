package proxy

import (
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/bgeesaman/cagey/internal/paths"
	"github.com/bgeesaman/cagey/internal/store"
)

type ActiveToolCall struct {
	mapKey         string
	ToolCallID     string
	SessionKey     string
	ConversationID string
	Harness        string
	WorkspacePath  string
	Cwd            string
	ToolName       string
	StartedAt      time.Time
	EndedAt        time.Time
}

// Correlator tracks in-flight tool executions so child HTTP/SSH requests hitting :11111
// are linked to `requests.tool_call_id`, `session_key`, and `workspace_path`.
type Correlator struct {
	mu    sync.RWMutex
	byID  map[string]*ActiveToolCall
	order []*ActiveToolCall
}

func NewCorrelator() *Correlator {
	return &Correlator{
		byID: make(map[string]*ActiveToolCall),
	}
}

func (c *Correlator) Start(toolCallID, sessionKey, conversationID, harness, workspacePath, cwd, toolName string) {
	mapKey := toolCallID
	if mapKey == "" {
		if conversationID == "" && workspacePath == "" {
			return
		}
		mapKey = "__sess__:" + harness + ":" + conversationID + ":" + workspacePath
	}
	wsNorm := paths.RealPathClean(workspacePath)
	cwdNorm := paths.RealPathClean(cwd)
	now := time.Now().UTC()

	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneLocked(now)

	if old, exists := c.byID[mapKey]; exists {
		for i, item := range c.order {
			if item == old {
				c.order = append(c.order[:i], c.order[i+1:]...)
				break
			}
		}
	}

	entry := &ActiveToolCall{
		mapKey:         mapKey,
		ToolCallID:     toolCallID,
		SessionKey:     sessionKey,
		ConversationID: conversationID,
		Harness:        harness,
		WorkspacePath:  wsNorm,
		Cwd:            cwdNorm,
		ToolName:       toolName,
		StartedAt:      now,
	}
	c.byID[mapKey] = entry
	c.order = append(c.order, entry)
}

func (c *Correlator) End(toolCallID string) {
	if toolCallID == "" {
		return
	}
	now := time.Now().UTC()
	c.mu.Lock()
	defer c.mu.Unlock()
	if entry, ok := c.byID[toolCallID]; ok {
		entry.EndedAt = now
		delete(c.byID, toolCallID)
		for i, item := range c.order {
			if item == entry {
				c.order = append(c.order[:i], c.order[i+1:]...)
				break
			}
		}
	}
	c.pruneLocked(now)
}

// EndForSession ends an active tool call strictly for sessionKey (matching either its scoped
// or raw toolCallID) without terminating an overlapping invocation from another session.
func (c *Correlator) EndForSession(sessionKey, toolCallID string) {
	toolCallID = strings.TrimSpace(toolCallID)
	sessionKey = strings.TrimSpace(sessionKey)
	if toolCallID == "" {
		return
	}
	if sessionKey == "" {
		c.End(toolCallID)
		return
	}

	scopedID := store.ScopedToolCallID(sessionKey, toolCallID)
	candidates := []string{toolCallID}
	if scopedID != "" && scopedID != toolCallID {
		candidates = []string{scopedID, toolCallID}
	}

	now := time.Now().UTC()
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, key := range candidates {
		entry, ok := c.byID[key]
		if !ok {
			continue
		}
		if entry.SessionKey != "" && entry.SessionKey != sessionKey {
			continue
		}
		entry.EndedAt = now
		delete(c.byID, key)
		for i, item := range c.order {
			if item == entry {
				c.order = append(c.order[:i], c.order[i+1:]...)
				break
			}
		}
	}
	c.pruneLocked(now)
}

func (c *Correlator) pruneLocked(now time.Time) {
	cutoff := now.Add(-15 * time.Minute)
	kept := c.order[:0]
	for _, item := range c.order {
		if item.StartedAt.Before(cutoff) {
			delete(c.byID, item.mapKey)
			continue
		}
		kept = append(kept, item)
	}
	c.order = kept
}

func (c *Correlator) Match(explicitToolCallID, conversationID, procCwd string) *ActiveToolCall {
	normCwd := paths.RealPathClean(procCwd)

	c.mu.RLock()
	defer c.mu.RUnlock()

	if explicitToolCallID != "" {
		if entry, ok := c.byID[explicitToolCallID]; ok {
			if conversationID == "" || entry.ConversationID == conversationID {
				cp := *entry
				return &cp
			}
		}
	}

	var fallback *ActiveToolCall
	for i := len(c.order) - 1; i >= 0; i-- {
		item := c.order[i]
		matched := false
		if conversationID != "" {
			matched = item.ConversationID == conversationID
		} else if normCwd != "" {
			if item.Cwd != "" && isWithinOrEqual(normCwd, item.Cwd) {
				matched = true
			} else if item.WorkspacePath != "" && isWithinOrEqual(normCwd, item.WorkspacePath) {
				matched = true
			}
		} else if len(c.order) == 1 && isShellTool(item.ToolName) {
			matched = true
		}
		if !matched {
			continue
		}
		if isShellTool(item.ToolName) {
			cp := *item
			return &cp
		}
		if fallback == nil {
			cp := *item
			fallback = &cp
		}
	}
	return fallback
}

// MatchByCwdUnambiguous resolves a kernel-verified process working directory (used for Apple
// SIP-protected binaries where KERN_PROCARGS2 cannot inspect envp) strictly when all matching
// active tool calls belong to a single session. When concurrent sessions share the same workspace,
// it returns (nil, commonWorkspacePath) so workspace-level rules still apply without misattributing
// per-session grants or tool_call_id across sessions.
func (c *Correlator) MatchByCwdUnambiguous(procCwd string) (matched *ActiveToolCall, ambiguousWorkspace string) {
	normCwd := paths.RealPathClean(procCwd)
	if normCwd == "" {
		return nil, ""
	}

	c.mu.RLock()
	defer c.mu.RUnlock()

	matchCount := 0
	var firstSK, firstWS string
	sameSession := true
	sameWorkspace := true
	var bestShell, fallback *ActiveToolCall

	for i := len(c.order) - 1; i >= 0; i-- {
		item := c.order[i]
		itemMatches := false
		if item.Cwd != "" && isWithinOrEqual(normCwd, item.Cwd) {
			itemMatches = true
		} else if item.WorkspacePath != "" && isWithinOrEqual(normCwd, item.WorkspacePath) {
			itemMatches = true
		}
		if !itemMatches {
			continue
		}

		itemSK := effectiveItemSessionKey(item)
		itemWS := item.WorkspacePath

		if matchCount == 0 {
			firstSK = itemSK
			firstWS = itemWS
			if firstWS == "" {
				sameWorkspace = false
			}
		} else {
			if itemSK != firstSK {
				sameSession = false
			}
			if itemWS == "" || itemWS != firstWS {
				sameWorkspace = false
			}
		}
		matchCount++

		if bestShell == nil && isShellTool(item.ToolName) {
			bestShell = item
		}
		if fallback == nil {
			fallback = item
		}
	}

	if matchCount == 0 {
		return nil, ""
	}
	if sameSession && sameWorkspace && firstWS != "" {
		chosen := bestShell
		if chosen == nil {
			chosen = fallback
		}
		cp := *chosen
		return &cp, ""
	}
	if !sameSession && sameWorkspace && firstWS != "" {
		return nil, firstWS
	}
	return nil, ""
}

func effectiveItemSessionKey(item *ActiveToolCall) string {
	if sk := strings.TrimSpace(item.SessionKey); sk != "" {
		return sk
	}
	h := strings.TrimSpace(item.Harness)
	if h == "" {
		h = "agy"
	}
	if cid := strings.TrimSpace(item.ConversationID); cid != "" {
		return h + ":conv:" + cid
	}
	return h + ":default"
}

func isShellTool(name string) bool {
	switch strings.ToLower(name) {
	case "run_command", "bash", "exec", "exec_command", "shell_command", "shell", "local_shell":
		return true
	default:
		return false
	}
}

func isWithinOrEqual(child, root string) bool {
	if child == "" || root == "" {
		return false
	}
	return child == root || strings.HasPrefix(child, root+string(filepath.Separator))
}
