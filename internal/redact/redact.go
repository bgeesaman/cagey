package redact

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/bgeesaman/cagey/internal/paths"
)

var (
	sensitiveSubstrings = []string{"token", "secret", "api-key", "apikey", "auth"}

	inlineSchemeTokenRe = regexp.MustCompile(`(?i)\b(Bearer|Basic|Token)\s+([A-Za-z0-9._~+/=-]{6,})`)
	inlineHeaderKeyRe   = regexp.MustCompile(`(?i)\b(X-Api-Key|X-Goog-Api-Key|Api-Key|Authorization)\s*[:=]\s*([^\s"'` + "`" + `,;]{6,})`)
)

// FingerprintToken returns the first 8 hex characters of SHA-256(secret).
func FingerprintToken(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])[:8]
}

// SanitizeHeaderValue formats a sensitive header value with deterministic SHA-256 fingerprinting.
func SanitizeHeaderValue(val string) (redacted string, hash8 string) {
	return SanitizeHeaderValueWithBinding(val, "")
}

// SanitizeHeaderValueWithBinding formats a sensitive header value with deterministic SHA-256 fingerprinting
// and an optional binding label (e.g. "gcloud:default").
func SanitizeHeaderValueWithBinding(val, binding string) (redacted string, hash8 string) {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return "[REDACTED sha256:00000000 len=0]", ""
	}
	bindTag := ""
	if binding != "" {
		bindTag = fmt.Sprintf(" binding=%s", binding)
	}
	if idx := strings.IndexByte(trimmed, ' '); idx > 0 {
		scheme := trimmed[:idx]
		lowerScheme := strings.ToLower(scheme)
		if lowerScheme == "bearer" || lowerScheme == "basic" || lowerScheme == "token" || strings.HasPrefix(lowerScheme, "aws4-") {
			tok := strings.TrimSpace(trimmed[idx+1:])
			if tok != "" {
				h := FingerprintToken(tok)
				return fmt.Sprintf("%s [REDACTED sha256:%s%s len=%d]", scheme, h, bindTag, len(tok)), h
			}
		}
	}
	h := FingerprintToken(trimmed)
	return fmt.Sprintf("[REDACTED sha256:%s%s len=%d]", h, bindTag, len(trimmed)), h
}

// IsSensitiveHeader reports whether headerName must be redacted based on config and built-in patterns.
func IsSensitiveHeader(headerName string, configured []string) bool {
	lower := strings.ToLower(strings.TrimSpace(headerName))
	for _, c := range configured {
		if lower == strings.ToLower(strings.TrimSpace(c)) {
			return true
		}
	}
	for _, sub := range sensitiveSubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

// RedactHeaders clones headers, replacing sensitive header values with deterministic SHA-256
// fingerprints, and returns the redacted map plus sorted distinct 8-char credential hashes.
func RedactHeaders(h http.Header, configured []string) (map[string][]string, []string) {
	return RedactHeadersWithBinding(h, configured, "")
}

// RedactHeadersWithBinding clones headers with optional credential binding attribution.
func RedactHeadersWithBinding(h http.Header, configured []string, binding string) (map[string][]string, []string) {
	if len(h) == 0 {
		return map[string][]string{}, nil
	}
	out := make(map[string][]string, len(h))
	hashSet := make(map[string]struct{})
	for k, vals := range h {
		sensitive := IsSensitiveHeader(k, configured)
		copied := make([]string, len(vals))
		for i, v := range vals {
			if sensitive {
				red, hash8 := SanitizeHeaderValueWithBinding(v, binding)
				copied[i] = red
				if hash8 != "" {
					hashSet[hash8] = struct{}{}
				}
			} else {
				copied[i] = v
			}
		}
		out[k] = copied
	}
	var hashes []string
	if len(hashSet) > 0 {
		hashes = make([]string, 0, len(hashSet))
		for h8 := range hashSet {
			hashes = append(hashes, h8)
		}
		sort.Strings(hashes)
	}
	return out, hashes
}

// IsTextualContentType checks if Content-Type is eligible for L7 body capture.
func IsTextualContentType(contentType string) (textual bool, explicit bool) {
	raw := strings.TrimSpace(contentType)
	if raw == "" {
		return false, false
	}
	mediaType, _, err := mime.ParseMediaType(raw)
	if err != nil {
		if semi := strings.IndexByte(raw, ';'); semi >= 0 {
			mediaType = strings.TrimSpace(raw[:semi])
		} else {
			mediaType = raw
		}
	}
	mt := strings.ToLower(mediaType)
	if strings.HasPrefix(mt, "text/") {
		return true, true
	}
	if strings.HasSuffix(mt, "+json") || strings.HasSuffix(mt, "+xml") {
		return true, true
	}
	switch mt {
	case "application/json",
		"application/xml",
		"application/x-www-form-urlencoded",
		"application/javascript",
		"application/x-javascript",
		"application/graphql",
		"application/yaml",
		"application/x-yaml":
		return true, true
	}
	return false, true
}

type BodyCaptureResult struct {
	Body          *string
	SizeBytes     int64
	Truncated     bool
	OmittedReason *string
}

func ProcessCapturedBody(capturedWire []byte, totalWireBytes int64, contentType, contentEncoding string, maxBodyBytes int) BodyCaptureResult {
	if maxBodyBytes <= 0 {
		maxBodyBytes = 262144
	}
	if totalWireBytes == 0 && len(capturedWire) == 0 {
		return BodyCaptureResult{SizeBytes: 0}
	}

	textual, explicit := IsTextualContentType(contentType)
	if explicit && !textual {
		reason := "binary_content_type"
		return BodyCaptureResult{
			SizeBytes:     totalWireBytes,
			OmittedReason: &reason,
		}
	}

	enc := strings.ToLower(strings.TrimSpace(contentEncoding))
	var decoded []byte
	truncated := totalWireBytes > int64(len(capturedWire))

	switch enc {
	case "", "identity":
		decoded = capturedWire
	case "gzip":
		gr, err := gzip.NewReader(bytes.NewReader(capturedWire))
		if err != nil {
			reason := "unsupported_or_partial_encoding"
			return BodyCaptureResult{SizeBytes: totalWireBytes, Truncated: truncated, OmittedReason: &reason}
		}
		defer gr.Close()
		b, err := io.ReadAll(io.LimitReader(gr, int64(maxBodyBytes)+1))
		if err != nil && len(b) == 0 {
			reason := "gzip_decode_error"
			return BodyCaptureResult{SizeBytes: totalWireBytes, Truncated: truncated, OmittedReason: &reason}
		}
		decoded = b
	case "deflate":
		fr := flate.NewReader(bytes.NewReader(capturedWire))
		defer fr.Close()
		b, err := io.ReadAll(io.LimitReader(fr, int64(maxBodyBytes)+1))
		if err != nil && len(b) == 0 {
			reason := "deflate_decode_error"
			return BodyCaptureResult{SizeBytes: totalWireBytes, Truncated: truncated, OmittedReason: &reason}
		}
		decoded = b
	default:
		reason := "unsupported_content_encoding"
		return BodyCaptureResult{
			SizeBytes:     totalWireBytes,
			OmittedReason: &reason,
		}
	}

	if !explicit {
		if bytes.IndexByte(decoded, 0) >= 0 || !utf8.Valid(decoded) {
			reason := "binary_content_type"
			return BodyCaptureResult{
				SizeBytes:     totalWireBytes,
				OmittedReason: &reason,
			}
		}
	}

	if len(decoded) > maxBodyBytes {
		decoded = decoded[:maxBodyBytes]
		truncated = true
	}
	str := RedactInlineSecrets(truncateValidUTF8(decoded))
	return BodyCaptureResult{
		Body:      &str,
		SizeBytes: totalWireBytes,
		Truncated: truncated,
	}
}

type WireCaptureTap struct {
	rc         io.ReadCloser
	maxCapture int
	mu         sync.Mutex
	buf        bytes.Buffer
	total      int64
}

func NewWireCaptureTap(rc io.ReadCloser, maxCapture int) *WireCaptureTap {
	if maxCapture <= 0 {
		maxCapture = 524288
	}
	return &WireCaptureTap{
		rc:         rc,
		maxCapture: maxCapture,
	}
}

func (t *WireCaptureTap) Read(p []byte) (int, error) {
	if t.rc == nil {
		return 0, io.EOF
	}
	n, err := t.rc.Read(p)
	if n > 0 {
		t.mu.Lock()
		t.total += int64(n)
		rem := t.maxCapture - t.buf.Len()
		if rem > 0 {
			toWrite := n
			if toWrite > rem {
				toWrite = rem
			}
			_, _ = t.buf.Write(p[:toWrite])
		}
		t.mu.Unlock()
	}
	return n, err
}

func (t *WireCaptureTap) Close() error {
	if t.rc == nil {
		return nil
	}
	return t.rc.Close()
}

func (t *WireCaptureTap) CapturedBytes() []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	src := t.buf.Bytes()
	if len(src) == 0 {
		return nil
	}
	cp := make([]byte, len(src))
	copy(cp, src)
	return cp
}

func (t *WireCaptureTap) TotalBytes() int64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.total
}

func MatchesSecretFilename(path string, globs []string) bool {
	if path == "" {
		return false
	}
	base := strings.ToLower(filepath.Base(path))
	for _, g := range globs {
		pattern := strings.ToLower(strings.TrimSpace(g))
		if pattern == "" {
			continue
		}
		if matched, err := filepath.Match(pattern, base); err == nil && matched {
			return true
		}
	}
	return false
}

func RedactInlineSecrets(s string) string {
	if s == "" {
		return s
	}
	s = inlineSchemeTokenRe.ReplaceAllStringFunc(s, func(m string) string {
		parts := inlineSchemeTokenRe.FindStringSubmatch(m)
		if len(parts) != 3 {
			return m
		}
		scheme, tok := parts[1], parts[2]
		if strings.HasPrefix(tok, "[REDACTED") {
			return m
		}
		h := FingerprintToken(tok)
		return fmt.Sprintf("%s [REDACTED sha256:%s len=%d]", scheme, h, len(tok))
	})
	s = inlineHeaderKeyRe.ReplaceAllStringFunc(s, func(m string) string {
		parts := inlineHeaderKeyRe.FindStringSubmatch(m)
		if len(parts) != 3 {
			return m
		}
		hdr, val := parts[1], parts[2]
		lowerVal := strings.ToLower(val)
		if lowerVal == "bearer" || lowerVal == "basic" || lowerVal == "token" || strings.HasPrefix(val, "[REDACTED") {
			return m
		}
		h := FingerprintToken(val)
		return fmt.Sprintf("%s: [REDACTED sha256:%s len=%d]", hdr, h, len(val))
	})
	return s
}

// SanitizeToolArgs sanitizes tool call arguments across agy, claude, codex, omp, and pi.
func SanitizeToolArgs(toolName string, args map[string]any, cfg paths.LoggingConfig) (string, string) {
	if len(args) == 0 {
		return "{}", ""
	}
	previewKB := cfg.MaxFileWritePreviewKB
	if previewKB < 0 {
		previewKB = 0
	}
	if previewKB > 256 {
		previewKB = 256
	}
	maxPreviewBytes := previewKB * 1024

	lowerTool := strings.ToLower(toolName)
	switch lowerTool {
	case "write_file", "write":
		pathVal := getStringField(args, "Path", "path", "file_path", "filePath")
		contentVal := getStringField(args, "Content", "content")
		sum := sha256.Sum256([]byte(contentVal))
		out := map[string]any{
			"path":       pathVal,
			"size_bytes": len(contentVal),
			"sha256":     hex.EncodeToString(sum[:]),
		}
		applyFilePreview(out, pathVal, contentVal, maxPreviewBytes, cfg.SecretFilenameGlobs)
		b, _ := json.Marshal(out)
		return string(b), pathVal

	case "edit_file", "edit", "multiedit":
		pathVal := getStringField(args, "Path", "path", "file_path", "filePath")
		var replacements []string
		editCount := 0
		for _, listKey := range []string{"Edits", "edits"} {
			if rawEdits, ok := args[listKey]; ok {
				if list, ok := rawEdits.([]any); ok {
					editCount = len(list)
					for _, item := range list {
						if m, ok := item.(map[string]any); ok {
							replacements = append(replacements, getStringField(m, "Replacement", "replacement", "new_string", "newText"))
						}
					}
				}
			}
		}
		if editCount == 0 {
			if rep := getStringField(args, "Replacement", "replacement", "new_string", "newText"); rep != "" {
				editCount = 1
				replacements = append(replacements, rep)
			}
		}
		combined := strings.Join(replacements, "\n")
		sum := sha256.Sum256([]byte(combined))
		out := map[string]any{
			"path":       pathVal,
			"edit_count": editCount,
			"size_bytes": len(combined),
			"sha256":     hex.EncodeToString(sum[:]),
		}
		applyFilePreview(out, pathVal, combined, maxPreviewBytes, cfg.SecretFilenameGlobs)
		b, _ := json.Marshal(out)
		return string(b), pathVal
	}

	sanitizedMap := sanitizeValueRecursive(args).(map[string]any)
	target := extractTargetSummary(lowerTool, sanitizedMap)
	b, err := json.Marshal(sanitizedMap)
	if err != nil {
		return "{}", target
	}
	const maxArgsJSON = 32768
	if len(b) > maxArgsJSON {
		trunc := truncateValidUTF8(b[:maxArgsJSON])
		wrapped, _ := json.Marshal(map[string]any{
			"_truncated": true,
			"preview":    trunc,
		})
		return string(wrapped), target
	}
	return string(b), target
}

func applyFilePreview(out map[string]any, pathVal, content string, maxPreviewBytes int, secretGlobs []string) {
	if MatchesSecretFilename(pathVal, secretGlobs) {
		out["preview_omitted"] = "secret_filename"
		return
	}
	if maxPreviewBytes <= 0 {
		out["preview_omitted"] = "disabled_by_config"
		return
	}
	raw := []byte(content)
	if len(raw) > maxPreviewBytes {
		out["preview"] = truncateValidUTF8(raw[:maxPreviewBytes])
		out["preview_truncated"] = true
	} else {
		out["preview"] = content
	}
}

func sanitizeValueRecursive(v any) any {
	switch val := v.(type) {
	case map[string]any:
		m := make(map[string]any, len(val))
		for k, inner := range val {
			if IsSensitiveHeader(k, nil) {
				if str, ok := inner.(string); ok {
					red, _ := SanitizeHeaderValue(str)
					m[k] = red
					continue
				}
			}
			m[k] = sanitizeValueRecursive(inner)
		}
		return m
	case []any:
		s := make([]any, len(val))
		for i, inner := range val {
			s[i] = sanitizeValueRecursive(inner)
		}
		return s
	case string:
		return RedactInlineSecrets(val)
	default:
		return v
	}
}

func extractTargetSummary(lowerTool string, args map[string]any) string {
	switch lowerTool {
	case "run_command", "bash":
		return getStringField(args, "CommandLine", "commandLine", "command", "cmd")
	case "read_file", "read", "view_file", "delete_file", "notebookedit":
		return getStringField(args, "Path", "path", "file_path", "filePath", "AbsolutePath", "notebook_path")
	case "call_mcp_tool":
		srv := getStringField(args, "ServerName", "serverName")
		tl := getStringField(args, "ToolName", "toolName")
		if srv != "" || tl != "" {
			return srv + ":" + tl
		}
	case "invoke_subagent":
		tn := strings.TrimSpace(getStringField(args, "TypeName", "typeName", "type_name"))
		rl := strings.TrimSpace(getStringField(args, "Role", "role"))
		if tn != "" && rl != "" {
			return tn + ": " + rl
		}
		if tn != "" {
			return tn
		}
		return rl
	case "define_subagent":
		return strings.TrimSpace(getStringField(args, "Name", "name"))
	case "swarm":
		act := strings.TrimSpace(getStringField(args, "action", "Action"))
		nm := strings.TrimSpace(getStringField(args, "name", "Name"))
		if act != "" && nm != "" {
			return act + ": " + nm
		}
		if nm != "" {
			return nm
		}
		return act
	case "task", "agent":
		st := strings.TrimSpace(getStringField(args, "subagent_type", "subagentType"))
		desc := strings.TrimSpace(getStringField(args, "description", "Description"))
		if st != "" && desc != "" {
			return st + ": " + desc
		}
		if st != "" {
			return st
		}
		return desc
	}
	for _, k := range []string{"Path", "path", "file_path", "CommandLine", "command", "host", "provider", "pattern", "query", "url"} {
		if s := getStringField(args, k); s != "" {
			return s
		}
	}
	return ""
}

func getStringField(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok {
				return s
			}
		}
	}
	return ""
}

func truncateValidUTF8(b []byte) string {
	for len(b) > 0 && !utf8.Valid(b) {
		if len(b) >= 4 && !utf8.Valid(b[:len(b)-3]) {
			return strings.ToValidUTF8(string(b), "\uFFFD")
		}
		b = b[:len(b)-1]
	}
	return string(b)
}
