package harness

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/bgeesaman/cagey/internal/store"
)

// ConversationSyncer syncs friendly session titles (`/rename` -> annotations.title),
// auto_summary (state.summary), and parent_conversation_id from Antigravity's local
// ConversationService ONLY onto existing cagey sessions (never inserting 0-entry historical sessions).
type ConversationSyncer struct {
	store  *store.Store
	client *http.Client

	mu           sync.Mutex
	lsAddress    string
	csrfToken    string
	seenConvs    map[string]struct{}
	lastFullSync time.Time
	closed       bool
	wg           sync.WaitGroup
}

func NewConversationSyncer(st *store.Store) *ConversationSyncer {
	return &ConversationSyncer{
		store: st,
		client: &http.Client{
			Timeout: 3 * time.Second,
		},
		seenConvs: make(map[string]struct{}),
		lsAddress: strings.TrimSpace(os.Getenv("ANTIGRAVITY_LS_ADDRESS")),
		csrfToken: strings.TrimSpace(os.Getenv("ANTIGRAVITY_CSRF_TOKEN")),
	}
}

func (c *ConversationSyncer) Close() {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	c.wg.Wait()
}

func (c *ConversationSyncer) ObserveEndpoint(convID, lsAddress, csrfToken string) {
	convID = strings.TrimSpace(convID)
	lsAddress = strings.TrimSpace(lsAddress)
	csrfToken = strings.TrimSpace(csrfToken)

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	if lsAddress != "" {
		c.lsAddress = lsAddress
	}
	if csrfToken != "" {
		c.csrfToken = csrfToken
	}
	curAddr := c.lsAddress
	curToken := c.csrfToken
	isNew := false
	if convID != "" {
		if _, exists := c.seenConvs[convID]; !exists {
			c.seenConvs[convID] = struct{}{}
			isNew = true
		}
	}
	if !isNew || curAddr == "" {
		c.mu.Unlock()
		return
	}
	c.wg.Add(1)
	c.mu.Unlock()

	go func() {
		defer c.wg.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = c.fetchAndApplySingle(ctx, curAddr, curToken, convID)
	}()
}

func (c *ConversationSyncer) SyncNow(ctx context.Context) {
	c.syncInternal(ctx, false)
}

func (c *ConversationSyncer) ForceSyncNow(ctx context.Context) {
	c.syncInternal(ctx, true)
}

func (c *ConversationSyncer) syncInternal(ctx context.Context, force bool) {
	c.mu.Lock()
	if c.closed || c.lsAddress == "" {
		c.mu.Unlock()
		return
	}
	if !force && time.Since(c.lastFullSync) < 5*time.Second {
		c.mu.Unlock()
		return
	}
	c.lastFullSync = time.Now()
	addr := c.lsAddress
	tok := c.csrfToken
	c.mu.Unlock()

	updatedSet := make(map[string]struct{})
	if convs, err := c.callListConversations(ctx, addr, tok); err == nil {
		for _, cv := range convs {
			if cv.ID == "" {
				continue
			}
			_ = c.store.UpdateExistingConversationMetadata(ctx, cv.ID, cv.Annotations.Title, cv.State.Summary, cv.Metadata.ParentConversationID)
			updatedSet[cv.ID] = struct{}{}
		}
	}

	sessions, err := c.store.ListSessions(ctx, store.ListSessionsFilter{
		Limit:   50,
		Harness: "agy",
	})
	if err == nil {
		for _, sm := range sessions {
			if sm.ConversationID == "" {
				continue
			}
			if _, already := updatedSet[sm.ConversationID]; already {
				continue
			}
			_ = c.fetchAndApplySingle(ctx, addr, tok, sm.ConversationID)
		}
	}
}

type agyConversation struct {
	ID       string `json:"id"`
	Metadata struct {
		ParentConversationID string `json:"parentConversationId"`
		RootConversationID   string `json:"rootConversationId"`
	} `json:"metadata"`
	Annotations struct {
		Title string `json:"title"`
	} `json:"annotations"`
	State struct {
		Summary string `json:"summary"`
	} `json:"state"`
}

func (c *ConversationSyncer) fetchAndApplySingle(ctx context.Context, addr, token, convID string) error {
	body, err := c.postConnectJSON(ctx, addr, token, "GetConversation", map[string]any{
		"conversationId": convID,
	})
	if err != nil {
		return err
	}
	var wrapper struct {
		Conversation *agyConversation `json:"conversation"`
	}
	var conv agyConversation
	if err := json.Unmarshal(body, &wrapper); err == nil && wrapper.Conversation != nil && wrapper.Conversation.ID != "" {
		conv = *wrapper.Conversation
	} else if err := json.Unmarshal(body, &conv); err != nil {
		return err
	}
	id := conv.ID
	if id == "" {
		id = convID
	}
	// Strictly update ONLY existing cagey sessions — never insert 0-entry historical sessions!
	return c.store.UpdateExistingConversationMetadata(ctx, id, conv.Annotations.Title, conv.State.Summary, conv.Metadata.ParentConversationID)
}

func (c *ConversationSyncer) callListConversations(ctx context.Context, addr, token string) ([]agyConversation, error) {
	body, err := c.postConnectJSON(ctx, addr, token, "ListConversations", map[string]any{
		"pageSize":        50,
		"includeArchived": true,
	})
	if err != nil {
		return nil, err
	}
	var resp struct {
		Conversations []agyConversation `json:"conversations"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, err
	}
	return resp.Conversations, nil
}

func (c *ConversationSyncer) postConnectJSON(ctx context.Context, addr, token, method string, payload any) ([]byte, error) {
	b, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	baseURL := addr
	if !strings.HasPrefix(baseURL, "http://") && !strings.HasPrefix(baseURL, "https://") {
		baseURL = "http://" + baseURL
	}
	endpoint := strings.TrimRight(baseURL, "/") + "/product.v1.ConversationService/" + method

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Connect-Protocol-Version", "1")
	if token != "" {
		req.Header.Set("x-antigravity-csrf-token", token)
	}

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("ConversationService/%s status %d", method, resp.StatusCode)
	}
	return respBytes, nil
}
