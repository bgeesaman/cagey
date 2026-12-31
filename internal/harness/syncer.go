package harness

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/bgeesaman/cagey/internal/paths"
	"github.com/bgeesaman/cagey/internal/store"
)

// ConversationSyncer syncs friendly session titles and summaries ONLY onto existing cagey sessions
// in traffic.db (never inserting 0-entry historical sessions):
//   - Antigravity (`agy`): queries local ConversationService (`/rename` -> annotations.title, state.summary)
//   - Claude Code (`claude`): reads `<claudeHome>/projects/*/<sessionId>.jsonl` (`custom-title` -> customTitle, `summary`, first user prompt)
//   - Codex (`codex`): reads `<codexHome>/session_index.jsonl` (`thread_name`)
//   - Oh My Pi (`omp`) & Pi (`pi`): reads `<home>/agent/sessions/**/*.jsonl` (`session_info.name`, `title_change`, header `title`, first user prompt)
type ConversationSyncer struct {
	store  *store.Store
	client *http.Client

	mu                 sync.Mutex
	lsAddress          string
	csrfToken          string
	seenConvs          map[string]struct{}
	agyTranscriptCache map[string]cachedAgyTranscriptFile
	extraAgyBrainDirs  []string
	piCache            map[string]cachedPiSessionFile
	claudeCache        map[string]cachedClaudeSessionFile
	codexIndexModNano  int64
	codexIndexSize     int64
	codexTitles        map[string]string
	geminiHomeOverride string
	claudeHomeOverride string
	codexHomeOverride  string
	ompHomeOverride    string
	piHomeOverride     string
	lastAgySync        time.Time
	lastLocalSync      time.Time
	closed             bool
	wg                 sync.WaitGroup
}

type cachedAgyTranscriptFile struct {
	modUnixNano int64
	size        int64
	subagents   map[string]string // childConversationID -> formatted "<TypeName>: <Role>" title (may be "" if unnamed)
}

type cachedClaudeSessionFile struct {
	modUnixNano int64
	size        int64
	title       string
	summary     string
	modelName   string
}

type cachedPiSessionFile struct {
	modUnixNano int64
	size        int64
	meta        piSessionMeta
}

type piSessionMeta struct {
	SessionID       string
	FileStem        string
	Cwd             string
	ParentID        string
	Title           string
	FirstUserPrompt string
	ModelName       string
	ModTime         time.Time
}

func NewConversationSyncer(st *store.Store) *ConversationSyncer {
	return &ConversationSyncer{
		store: st,
		client: &http.Client{
			Timeout: 3 * time.Second,
		},
		seenConvs:          make(map[string]struct{}),
		agyTranscriptCache: make(map[string]cachedAgyTranscriptFile),
		piCache:            make(map[string]cachedPiSessionFile),
		claudeCache:        make(map[string]cachedClaudeSessionFile),
		codexTitles:        make(map[string]string),
		lsAddress:          strings.TrimSpace(os.Getenv("ANTIGRAVITY_LS_ADDRESS")),
		csrfToken:          strings.TrimSpace(os.Getenv("ANTIGRAVITY_CSRF_TOKEN")),
	}
}

// SetGeminiHomeForTest overrides `~/.gemini` for Antigravity transcript lookup in unit tests.
func (c *ConversationSyncer) SetGeminiHomeForTest(geminiHome string) {
	c.mu.Lock()
	c.geminiHomeOverride = geminiHome
	c.mu.Unlock()
}

// ObserveArtifactDir records a custom Antigravity `brain/` directory observed from a hook's
// `artifactDirectoryPath` (`<appDataDir>/brain/<conversationId>`).
func (c *ConversationSyncer) ObserveArtifactDir(convID, artifactDir string) {
	convID = strings.TrimSpace(convID)
	artifactDir = strings.TrimSpace(artifactDir)
	if !isSafeConvDirName(convID) || artifactDir == "" {
		return
	}
	cleanDir := paths.RealPathClean(artifactDir)
	if filepath.Base(cleanDir) != convID {
		return
	}
	brainDir := filepath.Dir(cleanDir)
	if filepath.Base(brainDir) != "brain" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, existing := range c.extraAgyBrainDirs {
		if existing == brainDir {
			return
		}
	}
	if len(c.extraAgyBrainDirs) >= 16 {
		c.extraAgyBrainDirs = append(c.extraAgyBrainDirs[1:], brainDir)
	} else {
		c.extraAgyBrainDirs = append(c.extraAgyBrainDirs, brainDir)
	}
}

// SetHarnessHomesForTest overrides `~/.claude`, `~/.codex`, `~/.omp`, and `~/.pi` directories in unit tests.
func (c *ConversationSyncer) SetHarnessHomesForTest(claudeHome, codexHome, ompHome, piHome string) {
	c.mu.Lock()
	c.claudeHomeOverride = claudeHome
	c.codexHomeOverride = codexHome
	c.ompHomeOverride = ompHome
	c.piHomeOverride = piHome
	c.mu.Unlock()
}

// SetPiHomesForTest overrides `~/.omp` and `~/.pi` session lookup directories in unit tests.
func (c *ConversationSyncer) SetPiHomesForTest(ompHome, piHome string) {
	c.mu.Lock()
	c.ompHomeOverride = ompHome
	c.piHomeOverride = piHome
	c.mu.Unlock()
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
	if !isNew {
		c.mu.Unlock()
		return
	}
	c.wg.Add(1)
	c.mu.Unlock()

	go func() {
		defer c.wg.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if curAddr != "" {
			_ = c.fetchAndApplySingle(ctx, curAddr, curToken, convID)
		}
		c.syncAgySubagentTitles(ctx)
		c.syncClaudeSessions(ctx)
		c.syncCodexSessions(ctx)
		c.syncPiStyleSessions(ctx)
	}()
}

func (c *ConversationSyncer) SyncNow(ctx context.Context) {
	c.syncInternal(ctx, false)
}

func (c *ConversationSyncer) ForceSyncNow(ctx context.Context) {
	c.syncInternal(ctx, true)
}

func (c *ConversationSyncer) syncInternal(ctx context.Context, force bool) {
	now := time.Now()
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	runLocal := force || now.Sub(c.lastLocalSync) >= 2*time.Second
	if runLocal {
		c.lastLocalSync = now
	}
	runAgy := c.lsAddress != "" && (force || now.Sub(c.lastAgySync) >= 10*time.Second)
	if runAgy {
		c.lastAgySync = now
	}
	addr := c.lsAddress
	tok := c.csrfToken
	c.mu.Unlock()

	if runAgy {
		c.syncAgySessions(ctx, addr, tok)
	}
	if runLocal {
		c.syncAgySubagentTitles(ctx)
		c.syncClaudeSessions(ctx)
		c.syncCodexSessions(ctx)
		c.syncPiStyleSessions(ctx)
	}
}

func (c *ConversationSyncer) syncAgySessions(ctx context.Context, addr, tok string) {
	updatedSet := make(map[string]struct{})
	if convs, err := c.callListConversations(ctx, addr, tok); err == nil {
		for _, cv := range convs {
			if cv.ID == "" {
				continue
			}
			title := strings.TrimSpace(cv.Annotations.Title)
			if title == "" && cv.Metadata.ParentConversationID != "" {
				title = c.lookupAgySubagentTitle(cv.Metadata.ParentConversationID, cv.ID)
			}
			_ = c.store.UpdateExistingConversationMetadata(ctx, cv.ID, title, cv.State.Summary, cv.Metadata.ParentConversationID)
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

func (c *ConversationSyncer) syncClaudeSessions(ctx context.Context) {
	sessions, err := c.store.ListSessions(ctx, store.ListSessionsFilter{
		Limit:   50,
		Harness: "claude",
	})
	if err != nil || len(sessions) == 0 {
		return
	}

	c.mu.Lock()
	claudeOv := c.claudeHomeOverride
	c.mu.Unlock()

	dirs, err := resolveAllHomes("", claudeOv, "", "", "")
	if err != nil || strings.TrimSpace(dirs.claude) == "" {
		return
	}
	projectsRoot := filepath.Join(dirs.claude, "projects")
	projDirs, err := os.ReadDir(projectsRoot)
	if err != nil {
		return
	}

	for _, sm := range sessions {
		conv := strings.TrimSpace(sm.ConversationID)
		if conv == "" || conv == "default" {
			continue
		}
		targetFile := ""
		for _, pd := range projDirs {
			if !pd.IsDir() {
				continue
			}
			cand := filepath.Join(projectsRoot, pd.Name(), conv+".jsonl")
			if fi, err := os.Stat(cand); err == nil && !fi.IsDir() {
				targetFile = cand
				break
			}
		}
		if targetFile == "" {
			continue
		}

		title, summary, model := c.readClaudeSessionJSONL(targetFile)
		if title == "" && summary == "" && model == "" {
			continue
		}
		_ = c.store.UpdateExistingSessionByKey(ctx, sm.SessionKey, title, summary, "", model)
	}
}

func (c *ConversationSyncer) readClaudeSessionJSONL(fp string) (title, summary, modelName string) {
	fi, err := os.Stat(fp)
	if err != nil || fi.IsDir() {
		return "", "", ""
	}
	modNano := fi.ModTime().UnixNano()
	sz := fi.Size()

	c.mu.Lock()
	cached, ok := c.claudeCache[fp]
	c.mu.Unlock()
	if ok && cached.modUnixNano == modNano && cached.size == sz {
		return cached.title, cached.summary, cached.modelName
	}

	f, err := os.Open(fp)
	if err != nil {
		return "", "", ""
	}
	defer f.Close()

	var firstPrompt string
	reader := bufio.NewReaderSize(f, 64*1024)
	for {
		line, readErr := reader.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			inspectClaudeJSONLLine(trimmed, &title, &summary, &firstPrompt, &modelName)
		}
		if readErr != nil {
			break
		}
	}
	if summary == "" {
		summary = firstPrompt
	}

	c.mu.Lock()
	c.claudeCache[fp] = cachedClaudeSessionFile{
		modUnixNano: modNano,
		size:        sz,
		title:       title,
		summary:     summary,
		modelName:   modelName,
	}
	c.mu.Unlock()
	return title, summary, modelName
}

func inspectClaudeJSONLLine(line []byte, title, summary, firstPrompt, modelName *string) {
	var obj map[string]any
	if err := json.Unmarshal(line, &obj); err != nil {
		return
	}
	// Any line carrying explicit `customTitle` (e.g. `{"type":"custom-title","customTitle":"foobar",...}`) updates title!
	if ct := firstNonEmptyStr(obj["customTitle"], obj["custom_title"]); ct != "" {
		*title = cleanSingleLineTitle(ct, 120)
	}
	typ := strings.ToLower(strings.TrimSpace(asString(obj["type"])))
	switch typ {
	case "custom-title", "custom_title", "agent-name", "title", "rename":
		if t := firstNonEmptyStr(obj["customTitle"], obj["custom_title"], obj["agentName"], obj["title"], obj["name"]); t != "" {
			*title = cleanSingleLineTitle(t, 120)
		}
	case "summary":
		if s := firstNonEmptyStr(obj["summary"], obj["title"]); s != "" {
			*summary = cleanSingleLineTitle(s, 96)
		}
	case "assistant":
		if *modelName == "" {
			if msgMap, ok := obj["message"].(map[string]any); ok {
				if m := strings.TrimSpace(asString(msgMap["model"])); m != "" {
					*modelName = m
				}
			}
		}
	case "user":
		if *firstPrompt == "" {
			if isMeta, _ := obj["isMeta"].(bool); isMeta {
				return
			}
			if msgMap, ok := obj["message"].(map[string]any); ok {
				txt := extractUserMessageText(msgMap["content"])
				// Skip built-in Claude slash-command wrapper messages like `<command-name>/rename</command-name>`
				if txt != "" && !strings.HasPrefix(txt, "<command-") && !strings.HasPrefix(txt, "<local-command-") {
					*firstPrompt = cleanSingleLineTitle(txt, 72)
				}
			}
		}
	}
}

func (c *ConversationSyncer) syncCodexSessions(ctx context.Context) {
	sessions, err := c.store.ListSessions(ctx, store.ListSessionsFilter{
		Limit:   50,
		Harness: "codex",
	})
	if err != nil || len(sessions) == 0 {
		return
	}

	c.mu.Lock()
	codexOv := c.codexHomeOverride
	c.mu.Unlock()

	dirs, err := resolveAllHomes("", "", codexOv, "", "")
	if err != nil || strings.TrimSpace(dirs.codex) == "" {
		return
	}
	indexPath := filepath.Join(dirs.codex, "session_index.jsonl")
	titles := c.loadCodexSessionIndex(indexPath)
	if len(titles) == 0 {
		return
	}

	for _, sm := range sessions {
		conv := strings.TrimSpace(sm.ConversationID)
		if conv == "" {
			continue
		}
		if t := titles[conv]; t != "" {
			_ = c.store.UpdateExistingSessionByKey(ctx, sm.SessionKey, t, "", "", "")
		}
	}
}

func (c *ConversationSyncer) loadCodexSessionIndex(indexPath string) map[string]string {
	fi, err := os.Stat(indexPath)
	if err != nil || fi.IsDir() {
		return nil
	}
	modNano := fi.ModTime().UnixNano()
	sz := fi.Size()

	c.mu.Lock()
	if c.codexIndexModNano == modNano && c.codexIndexSize == sz && len(c.codexTitles) > 0 {
		cp := make(map[string]string, len(c.codexTitles))
		for k, v := range c.codexTitles {
			cp[k] = v
		}
		c.mu.Unlock()
		return cp
	}
	c.mu.Unlock()

	f, err := os.Open(indexPath)
	if err != nil {
		return nil
	}
	defer f.Close()

	parsed := make(map[string]string)
	reader := bufio.NewReaderSize(f, 64*1024)
	for {
		line, readErr := reader.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			var obj map[string]any
			if json.Unmarshal(trimmed, &obj) == nil {
				id := strings.TrimSpace(asString(obj["id"]))
				t := firstNonEmptyStr(obj["thread_name"], obj["title"], obj["name"])
				if id != "" && t != "" {
					parsed[id] = cleanSingleLineTitle(t, 120)
				}
			}
		}
		if readErr != nil {
			break
		}
	}

	c.mu.Lock()
	c.codexIndexModNano = modNano
	c.codexIndexSize = sz
	c.codexTitles = parsed
	c.mu.Unlock()
	return parsed
}

func (c *ConversationSyncer) syncPiStyleSessions(ctx context.Context) {
	c.mu.Lock()
	ompOv := c.ompHomeOverride
	piOv := c.piHomeOverride
	c.mu.Unlock()

	dirs, err := resolveAllHomes("", "", "", ompOv, piOv)
	if err != nil {
		return
	}

	for _, target := range []struct {
		harness string
		home    string
	}{
		{"omp", dirs.omp},
		{"pi", dirs.pi},
	} {
		if strings.TrimSpace(target.home) == "" {
			continue
		}
		sessions, err := c.store.ListSessions(ctx, store.ListSessionsFilter{
			Limit:   50,
			Harness: target.harness,
		})
		if err != nil || len(sessions) == 0 {
			continue
		}

		metas := c.scanPiSessionDir(target.home)
		if len(metas) == 0 {
			continue
		}

		for _, sm := range sessions {
			matched := matchPiSessionMeta(sm, metas)
			if matched == nil {
				continue
			}
			if matched.Title == "" && matched.FirstUserPrompt == "" && matched.ModelName == "" && matched.ParentID == "" {
				continue
			}
			_ = c.store.UpdateExistingSessionByKey(
				ctx,
				sm.SessionKey,
				matched.Title,
				matched.FirstUserPrompt,
				matched.ParentID,
				matched.ModelName,
			)
		}
	}
}

func matchPiSessionMeta(sm store.SessionSummary, metas []piSessionMeta) *piSessionMeta {
	conv := strings.TrimSpace(sm.ConversationID)
	if conv != "" && conv != "default" {
		for i := range metas {
			m := &metas[i]
			if m.SessionID == conv || m.FileStem == conv || strings.HasSuffix(m.FileStem, "_"+conv) {
				return m
			}
			if len(conv) >= 8 && strings.HasPrefix(m.SessionID, conv) {
				return m
			}
		}
	}

	// Fallback for sessions whose conversationId was recorded as "default" or empty:
	// pick the most recently modified JSONL session matching the session's workspace cwd.
	if conv == "" || conv == "default" {
		wantWS := paths.RealPathClean(sm.WorkspacePath)
		var best *piSessionMeta
		for i := range metas {
			m := &metas[i]
			if wantWS != "" && m.Cwd != "" && m.Cwd != wantWS {
				continue
			}
			if best == nil || m.ModTime.After(best.ModTime) {
				best = m
			}
		}
		return best
	}
	return nil
}

func (c *ConversationSyncer) scanPiSessionDir(homeDir string) []piSessionMeta {
	roots := []string{
		filepath.Join(homeDir, "agent", "sessions"),
		filepath.Join(homeDir, "sessions"),
	}
	var files []string
	seenFiles := make(map[string]bool)
	for _, root := range roots {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, ent := range entries {
			full := filepath.Join(root, ent.Name())
			if ent.IsDir() {
				subEntries, err := os.ReadDir(full)
				if err != nil {
					continue
				}
				for _, sub := range subEntries {
					if !sub.IsDir() && strings.HasSuffix(strings.ToLower(sub.Name()), ".jsonl") {
						sf := filepath.Join(full, sub.Name())
						if !seenFiles[sf] {
							seenFiles[sf] = true
							files = append(files, sf)
						}
					}
				}
			} else if strings.HasSuffix(strings.ToLower(ent.Name()), ".jsonl") {
				if !seenFiles[full] {
					seenFiles[full] = true
					files = append(files, full)
				}
			}
		}
	}
	if len(files) == 0 {
		return nil
	}

	out := make([]piSessionMeta, 0, len(files))
	for _, fp := range files {
		fi, err := os.Stat(fp)
		if err != nil || fi.IsDir() {
			continue
		}
		modNano := fi.ModTime().UnixNano()
		sz := fi.Size()

		c.mu.Lock()
		cached, ok := c.piCache[fp]
		c.mu.Unlock()
		if ok && cached.modUnixNano == modNano && cached.size == sz {
			out = append(out, cached.meta)
			continue
		}

		meta, err := parsePiSessionJSONL(fp, fi.ModTime())
		if err != nil {
			continue
		}
		c.mu.Lock()
		c.piCache[fp] = cachedPiSessionFile{
			modUnixNano: modNano,
			size:        sz,
			meta:        meta,
		}
		c.mu.Unlock()
		out = append(out, meta)
	}
	return out
}

func extractSessionIDFromFilename(fp string) (stem string, id string) {
	base := filepath.Base(fp)
	stem = strings.TrimSuffix(base, filepath.Ext(base))
	if idx := strings.IndexByte(stem, '_'); idx >= 0 && idx+1 < len(stem) {
		return stem, stem[idx+1:]
	}
	return stem, stem
}

func parsePiSessionJSONL(fp string, modTime time.Time) (piSessionMeta, error) {
	f, err := os.Open(fp)
	if err != nil {
		return piSessionMeta{}, err
	}
	defer f.Close()

	stem, fallbackID := extractSessionIDFromFilename(fp)
	meta := piSessionMeta{
		SessionID: fallbackID,
		FileStem:  stem,
		ModTime:   modTime,
	}

	reader := bufio.NewReaderSize(f, 64*1024)
	for {
		line, readErr := reader.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			inspectPiJSONLLine(trimmed, &meta)
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return meta, readErr
		}
	}
	return meta, nil
}

func inspectPiJSONLLine(line []byte, meta *piSessionMeta) {
	var obj map[string]any
	if err := json.Unmarshal(line, &obj); err != nil {
		return
	}
	typ := strings.ToLower(strings.TrimSpace(asString(obj["type"])))
	switch typ {
	case "session":
		if id := strings.TrimSpace(asString(obj["id"])); id != "" {
			meta.SessionID = id
		}
		if cwd := strings.TrimSpace(asString(obj["cwd"])); cwd != "" {
			meta.Cwd = paths.RealPathClean(cwd)
		}
		if p := strings.TrimSpace(asString(obj["parentSession"])); p != "" {
			_, pid := extractSessionIDFromFilename(p)
			meta.ParentID = pid
		}
		if t := firstNonEmptyStr(obj["title"], obj["name"], obj["label"]); t != "" {
			meta.Title = cleanSingleLineTitle(t, 120)
		}

	case "session_info", "title_change", "session_title", "session_name", "rename":
		if t := firstNonEmptyStr(obj["name"], obj["title"], obj["sessionName"], obj["label"], obj["value"]); t != "" {
			meta.Title = cleanSingleLineTitle(t, 120)
		} else if dataMap, ok := obj["data"].(map[string]any); ok {
			if dt := firstNonEmptyStr(dataMap["name"], dataMap["title"], dataMap["label"]); dt != "" {
				meta.Title = cleanSingleLineTitle(dt, 120)
			}
		}

	case "custom":
		ct := strings.ToLower(strings.TrimSpace(asString(obj["customType"])))
		if strings.Contains(ct, "title") || strings.Contains(ct, "name") || strings.Contains(ct, "session") {
			if dataMap, ok := obj["data"].(map[string]any); ok {
				if dt := firstNonEmptyStr(dataMap["name"], dataMap["title"], dataMap["value"]); dt != "" {
					meta.Title = cleanSingleLineTitle(dt, 120)
				}
			} else if ds := strings.TrimSpace(asString(obj["data"])); ds != "" {
				meta.Title = cleanSingleLineTitle(ds, 120)
			}
		}

	case "model_change":
		if m := firstNonEmptyStr(obj["modelId"], obj["model"]); m != "" {
			meta.ModelName = m
		}

	case "message":
		msgMap, ok := obj["message"].(map[string]any)
		if !ok {
			return
		}
		if meta.ModelName == "" {
			if m := firstNonEmptyStr(msgMap["model"], obj["model"]); m != "" {
				meta.ModelName = m
			}
		}
		if meta.FirstUserPrompt == "" && strings.EqualFold(asString(msgMap["role"]), "user") {
			if txt := extractUserMessageText(msgMap["content"]); txt != "" {
				meta.FirstUserPrompt = cleanSingleLineTitle(txt, 72)
			}
		}
	}
}

func asString(v any) string {
	s, _ := v.(string)
	return s
}

func firstNonEmptyStr(vals ...any) string {
	for _, v := range vals {
		if s, ok := v.(string); ok {
			if ts := strings.TrimSpace(s); ts != "" {
				return ts
			}
		}
	}
	return ""
}

func extractUserMessageText(content any) string {
	switch c := content.(type) {
	case string:
		return strings.TrimSpace(c)
	case []any:
		var parts []string
		for _, item := range c {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			bt := strings.ToLower(strings.TrimSpace(asString(m["type"])))
			if bt == "" || bt == "text" {
				if t := strings.TrimSpace(asString(m["text"])); t != "" {
					parts = append(parts, t)
				}
			}
		}
		return strings.Join(parts, " ")
	default:
		return ""
	}
}

func cleanSingleLineTitle(raw string, maxRunes int) string {
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return ""
	}
	joined := strings.Join(fields, " ")
	if maxRunes <= 0 || utf8.RuneCountInString(joined) <= maxRunes {
		return joined
	}
	runes := []rune(joined)
	return strings.TrimSpace(string(runes[:maxRunes-1])) + "…"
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
	title := strings.TrimSpace(conv.Annotations.Title)
	if title == "" && conv.Metadata.ParentConversationID != "" {
		title = c.lookupAgySubagentTitle(conv.Metadata.ParentConversationID, id)
	}
	return c.store.UpdateExistingConversationMetadata(ctx, id, title, conv.State.Summary, conv.Metadata.ParentConversationID)
}

var reTranscriptConvID = regexp.MustCompile(`"conversation(?:Id|_id)"\s*:\s*"([A-Za-z0-9_-]{8,128})"`)

// FormatSubagentLabel formats a subagent display title as "<TypeName>: <Role>" when both are
// present, or whichever field is non-empty, returning "" when neither is set (falling back to
// conversationId in ComputeDisplayName / CageyUI).
func FormatSubagentLabel(typeName, role string) string {
	tn := cleanSingleLineTitle(typeName, 64)
	rl := cleanSingleLineTitle(role, 96)
	if tn != "" && rl != "" {
		return cleanSingleLineTitle(tn+": "+rl, 120)
	}
	if tn != "" {
		return tn
	}
	return rl
}

func isSafeConvDirName(id string) bool {
	id = strings.TrimSpace(id)
	if id == "" || id == "." || id == ".." || id == "default" {
		return false
	}
	if strings.Contains(id, "..") || strings.ContainsAny(id, "/\\") {
		return false
	}
	return true
}

func (c *ConversationSyncer) agyBrainRoots() []string {
	c.mu.Lock()
	geminiOv := c.geminiHomeOverride
	extras := append([]string(nil), c.extraAgyBrainDirs...)
	c.mu.Unlock()

	var roots []string
	seen := make(map[string]bool)
	addRoot := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" || seen[p] {
			return
		}
		seen[p] = true
		roots = append(roots, p)
	}

	for i := len(extras) - 1; i >= 0; i-- {
		addRoot(extras[i])
	}

	dirs, err := resolveAllHomes(geminiOv, "", "", "", "")
	if err == nil && strings.TrimSpace(dirs.gemini) != "" {
		for _, prod := range []string{"antigravity-cli", "antigravity", "antigravity-ide"} {
			addRoot(filepath.Join(dirs.gemini, prod, "brain"))
		}
		if entries, rErr := os.ReadDir(dirs.gemini); rErr == nil {
			for _, ent := range entries {
				if ent.IsDir() && strings.HasPrefix(ent.Name(), "antigravity") {
					addRoot(filepath.Join(dirs.gemini, ent.Name(), "brain"))
				}
			}
		}
	}
	return roots
}

func (c *ConversationSyncer) syncAgySubagentTitles(ctx context.Context) {
	sessions, err := c.store.ListSessions(ctx, store.ListSessionsFilter{
		Limit:   50,
		Harness: "agy",
	})
	if err != nil || len(sessions) == 0 {
		return
	}

	var untitled []store.SessionSummary
	parentCandidates := make([]string, 0, len(sessions))
	seenParents := make(map[string]bool)
	addParent := func(id string) {
		id = strings.TrimSpace(id)
		if !isSafeConvDirName(id) || seenParents[id] {
			return
		}
		seenParents[id] = true
		parentCandidates = append(parentCandidates, id)
	}

	for _, sm := range sessions {
		cid := strings.TrimSpace(sm.ConversationID)
		if !isSafeConvDirName(cid) {
			continue
		}
		if strings.TrimSpace(sm.Title) == "" {
			untitled = append(untitled, sm)
			addParent(sm.ParentConversationID)
		}
	}
	if len(untitled) == 0 {
		return
	}

	// Also consider active agy sessions in traffic.db as potential parents when ConversationService
	// has not yet populated parent_conversation_id on a newly spawned subagent row.
	for _, sm := range sessions {
		addParent(sm.ConversationID)
	}

	roots := c.agyBrainRoots()
	if len(roots) == 0 {
		return
	}

	type resolvedChild struct {
		parentID string
		title    string
	}
	resolved := make(map[string]resolvedChild)
	for _, pid := range parentCandidates {
		subMap := c.readAgyParentSubagents(pid, roots)
		for childID, title := range subMap {
			if existing, ok := resolved[childID]; ok && existing.title != "" {
				continue
			}
			resolved[childID] = resolvedChild{
				parentID: pid,
				title:    title,
			}
		}
	}

	for _, sm := range untitled {
		cid := strings.TrimSpace(sm.ConversationID)
		info, ok := resolved[cid]
		if !ok {
			continue
		}
		newParent := info.parentID
		if strings.TrimSpace(sm.ParentConversationID) != "" {
			newParent = ""
		}
		if info.title == "" && newParent == "" {
			continue
		}
		_ = c.store.UpdateExistingConversationMetadata(ctx, cid, info.title, "", newParent)
	}
}

func (c *ConversationSyncer) lookupAgySubagentTitle(parentConvID, childConvID string) string {
	parentConvID = strings.TrimSpace(parentConvID)
	childConvID = strings.TrimSpace(childConvID)
	if !isSafeConvDirName(parentConvID) || !isSafeConvDirName(childConvID) {
		return ""
	}
	roots := c.agyBrainRoots()
	if len(roots) == 0 {
		return ""
	}
	subMap := c.readAgyParentSubagents(parentConvID, roots)
	return subMap[childConvID]
}

func (c *ConversationSyncer) readAgyParentSubagents(parentConvID string, roots []string) map[string]string {
	if !isSafeConvDirName(parentConvID) {
		return nil
	}
	for _, root := range roots {
		fp := filepath.Join(root, parentConvID, ".system_generated", "logs", "transcript.jsonl")
		fi, err := os.Stat(fp)
		if err != nil || fi.IsDir() {
			continue
		}
		modNano := fi.ModTime().UnixNano()
		sz := fi.Size()

		c.mu.Lock()
		cached, ok := c.agyTranscriptCache[fp]
		c.mu.Unlock()
		if ok && cached.modUnixNano == modNano && cached.size == sz {
			return cached.subagents
		}

		parsed, err := parseAgyTranscriptSubagents(fp)
		if err != nil {
			continue
		}
		c.mu.Lock()
		c.agyTranscriptCache[fp] = cachedAgyTranscriptFile{
			modUnixNano: modNano,
			size:        sz,
			subagents:   parsed,
		}
		c.mu.Unlock()
		return parsed
	}
	return nil
}

type pendingAgyToolCall struct {
	isSpawn         bool
	singleSpawnOnly bool
	label           string
}

func parseAgyTranscriptSubagents(fp string) (map[string]string, error) {
	f, err := os.Open(fp)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	out := make(map[string]string)
	var pending []pendingAgyToolCall
	pendingIdx := 0

	reader := bufio.NewReaderSize(f, 64*1024)
	for {
		line, readErr := reader.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			inspectAgyTranscriptLine(trimmed, &pending, &pendingIdx, out)
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return out, readErr
		}
	}
	return out, nil
}

func inspectAgyTranscriptLine(line []byte, pending *[]pendingAgyToolCall, pendingIdx *int, out map[string]string) {
	var obj map[string]any
	if err := json.Unmarshal(line, &obj); err != nil {
		return
	}
	stepType := strings.ToUpper(strings.TrimSpace(asString(obj["type"])))
	switch stepType {
	case "PLANNER_RESPONSE":
		*pending = (*pending)[:0]
		*pendingIdx = 0
		rawCalls, ok := obj["tool_calls"].([]any)
		if !ok {
			return
		}
		for _, rawTC := range rawCalls {
			tc, ok := rawTC.(map[string]any)
			if !ok {
				*pending = append(*pending, pendingAgyToolCall{})
				continue
			}
			name := strings.ToLower(strings.TrimSpace(asString(tc["name"])))
			args, _ := tc["args"].(map[string]any)
			switch name {
			case "invoke_subagent":
				tn := decodeAgyTranscriptArg(args, "TypeName", "typeName", "type_name")
				rl := decodeAgyTranscriptArg(args, "Role", "role")
				*pending = append(*pending, pendingAgyToolCall{
					isSpawn: true,
					label:   FormatSubagentLabel(tn, rl),
				})
			case "swarm":
				act := strings.ToLower(decodeAgyTranscriptArg(args, "action", "Action"))
				nm := decodeAgyTranscriptArg(args, "name", "Name")
				if act == "add" && nm != "" {
					*pending = append(*pending, pendingAgyToolCall{
						isSpawn:         true,
						singleSpawnOnly: true,
						label:           FormatSubagentLabel("", nm),
					})
				} else {
					*pending = append(*pending, pendingAgyToolCall{})
				}
			default:
				*pending = append(*pending, pendingAgyToolCall{})
			}
		}

	case "USER_INPUT":
		*pending = (*pending)[:0]
		*pendingIdx = 0

	case "SYSTEM_MESSAGE", "EPHEMERAL_MESSAGE", "ERROR_MESSAGE", "CHECKPOINT":
		// Async notifications do not consume a tool-call result slot.

	default:
		if *pendingIdx >= len(*pending) {
			return
		}
		cur := (*pending)[*pendingIdx]
		*pendingIdx++
		if !cur.isSpawn {
			return
		}
		ids := extractSpawnedConvIDs(obj)
		if len(ids) == 0 {
			return
		}
		if cur.singleSpawnOnly && len(ids) != 1 {
			return
		}
		childID := ids[0]
		if !isSafeConvDirName(childID) {
			return
		}
		if cur.label != "" || out[childID] == "" {
			out[childID] = cur.label
		}
	}
}

func decodeAgyTranscriptArg(args map[string]any, keys ...string) string {
	if len(args) == 0 {
		return ""
	}
	for _, k := range keys {
		raw, exists := args[k]
		if !exists || raw == nil {
			continue
		}
		s, ok := raw.(string)
		if !ok {
			continue
		}
		s = strings.TrimSpace(s)
		if len(s) >= 2 && strings.HasPrefix(s, "\"") && strings.HasSuffix(s, "\"") {
			var unquoted string
			if err := json.Unmarshal([]byte(s), &unquoted); err == nil {
				s = strings.TrimSpace(unquoted)
			}
		}
		if s != "" {
			return s
		}
	}
	return ""
}

func extractSpawnedConvIDs(obj map[string]any) []string {
	var ids []string
	seen := make(map[string]bool)
	addID := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			return
		}
		seen[v] = true
		ids = append(ids, v)
	}
	for _, k := range []string{"conversationId", "conversation_id", "subagentConversationId"} {
		addID(asString(obj[k]))
	}
	if content := asString(obj["content"]); content != "" {
		matches := reTranscriptConvID.FindAllStringSubmatch(content, -1)
		for _, m := range matches {
			if len(m) >= 2 {
				addID(m[1])
			}
		}
	}
	return ids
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
