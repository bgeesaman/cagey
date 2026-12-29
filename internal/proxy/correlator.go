package proxy

import (
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/bgeesaman/cagey/internal/paths"
)

type ActiveToolCall struct {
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

func (c *Correlator) pruneLocked(now time.Time) {
	cutoff := now.Add(-15 * time.Minute)
	kept := c.order[:0]
	for _, item := range c.order {
		if item.StartedAt.Before(cutoff) {
			delete(c.byID, item.ToolCallID)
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
			cp := *entry
			return &cp
		}
	}

	var fallback *ActiveToolCall
	for i := len(c.order) - 1; i >= 0; i-- {
		item := c.order[i]
		matched := false
		if conversationID != "" && item.ConversationID == conversationID {
			matched = true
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

func isShellTool(name string) bool {
	switch strings.ToLower(name) {
	case "run_command", "bash", "exec":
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
