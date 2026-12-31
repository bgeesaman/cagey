package mcpserver

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/bgeesaman/cagey/internal/approval"
	"github.com/bgeesaman/cagey/internal/daemon"
	"github.com/bgeesaman/cagey/internal/execbox"
	"github.com/bgeesaman/cagey/internal/hook"
	"github.com/bgeesaman/cagey/internal/ipc"
	"github.com/bgeesaman/cagey/internal/paths"
	"github.com/bgeesaman/cagey/internal/store"
	"github.com/bgeesaman/cagey/internal/trust"
)

const defaultServerVersion = "0.3.2"

type Options struct {
	Layout        *paths.Layout
	Harness       string // agy | claude | codex | omp | pi
	ForensicsMode bool   // false = 5 narrow coding-session `request_*` tools; true = 10 forensic & proposal tools
	WorkspacePath string
	SessionID     string
	ToolCallID    string
	UserHome      string
	Version       string
}

type Server struct {
	layout        *paths.Layout
	harness       string
	forensicsMode bool
	workspacePath string
	sessionID     string
	toolCallID    string
	userHome      string
	version       string
}

func New(opts Options) (*Server, error) {
	layout := opts.Layout
	if layout == nil {
		var err error
		layout, err = paths.Resolve()
		if err != nil {
			return nil, err
		}
	}
	harness := strings.ToLower(strings.TrimSpace(opts.Harness))
	if harness == "" {
		harness = firstNonEmpty(os.Getenv("CAGEY_HARNESS"), "agy")
	}
	ws := strings.TrimSpace(opts.WorkspacePath)
	if ws == "" {
		ws = os.Getenv("CAGEY_WORKSPACE")
	}
	if ws == "" {
		ws, _ = os.Getwd()
	}
	sess := strings.TrimSpace(opts.SessionID)
	if sess == "" {
		sess = firstNonEmpty(
			os.Getenv("CAGEY_SESSION_ID"),
			os.Getenv("ANTIGRAVITY_CONVERSATION_ID"),
			os.Getenv("CLAUDE_SESSION_ID"),
		)
	}
	ver := strings.TrimSpace(opts.Version)
	if ver == "" {
		ver = defaultServerVersion
	}
	return &Server{
		layout:        layout,
		harness:       harness,
		forensicsMode: opts.ForensicsMode,
		workspacePath: paths.RealPathClean(ws),
		sessionID:     sess,
		toolCallID:    strings.TrimSpace(opts.ToolCallID),
		userHome:      opts.UserHome,
		version:       ver,
	}, nil
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (s *Server) Serve(ctx context.Context, r io.Reader, w io.Writer) error {
	br := bufio.NewReader(r)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		payload, framed, err := readRPCMessage(br)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if len(strings.TrimSpace(string(payload))) == 0 {
			continue
		}

		var req rpcRequest
		if err := json.Unmarshal(payload, &req); err != nil {
			resp := rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: -32700, Message: "parse error: " + err.Error()},
			}
			if wErr := writeRPCMessage(w, resp, framed); wErr != nil {
				return wErr
			}
			continue
		}

		if len(req.ID) == 0 {
			continue
		}

		resp := s.handleRequest(ctx, req)
		if err := writeRPCMessage(w, resp, framed); err != nil {
			return err
		}
	}
}

func readRPCMessage(br *bufio.Reader) ([]byte, bool, error) {
	for {
		line, err := br.ReadString('\n')
		if err != nil && len(line) == 0 {
			return nil, false, err
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			if err != nil {
				return nil, false, err
			}
			continue
		}
		if strings.HasPrefix(strings.ToLower(trimmed), "content-length:") {
			valStr := strings.TrimSpace(trimmed[len("content-length:"):])
			n, pErr := strconv.Atoi(valStr)
			if pErr != nil || n < 0 || n > 16*1024*1024 {
				return nil, true, fmt.Errorf("invalid Content-Length %q", valStr)
			}
			for {
				hdrLine, hErr := br.ReadString('\n')
				if hErr != nil {
					return nil, true, hErr
				}
				if strings.TrimSpace(hdrLine) == "" {
					break
				}
			}
			buf := make([]byte, n)
			if _, rErr := io.ReadFull(br, buf); rErr != nil {
				return nil, true, rErr
			}
			return buf, true, nil
		}
		return []byte(trimmed), false, nil
	}
}

func writeRPCMessage(w io.Writer, resp rpcResponse, framed bool) error {
	b, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	if framed {
		hdr := fmt.Sprintf("Content-Length: %d\r\n\r\n", len(b))
		if _, err := io.WriteString(w, hdr); err != nil {
			return err
		}
		_, err = w.Write(b)
		return err
	}
	b = append(b, '\n')
	_, err = w.Write(b)
	return err
}

func (s *Server) handleRequest(ctx context.Context, req rpcRequest) rpcResponse {
	switch req.Method {
	case "initialize":
		var initParams struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &initParams)
		protoVer := "2024-11-05"
		if initParams.ProtocolVersion != "" {
			protoVer = initParams.ProtocolVersion
		}
		srvName := "cagey"
		if s.forensicsMode {
			srvName = "cagey-forensics"
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": protoVer,
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
				"serverInfo": map[string]any{
					"name":    srvName,
					"version": firstNonEmpty(s.version, defaultServerVersion),
				},
			},
		}

	case "ping":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}

	case "tools/list":
		var defs []map[string]any
		if s.forensicsMode {
			defs = forensicToolDefinitions()
		} else {
			defs = codingRequestToolDefinitions()
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": defs},
		}

	case "tools/call":
		var callParams struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &callParams); err != nil {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: "invalid tools/call params: " + err.Error()},
			}
		}
		var (
			res    any
			isErr  bool
			rpcErr *rpcError
		)
		if s.forensicsMode {
			res, isErr, rpcErr = s.callForensicTool(ctx, callParams.Name, callParams.Arguments)
		} else {
			res, isErr, rpcErr = s.CallCodingRequestTool(ctx, callParams.Name, callParams.Arguments, false)
		}
		if rpcErr != nil {
			return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: rpcErr}
		}
		textBytes, _ := json.MarshalIndent(res, "", "  ")
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []map[string]any{
					{"type": "text", "text": string(textBytes)},
				},
				"isError": isErr,
			},
		}

	default:
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: fmt.Sprintf("method %q not found", req.Method)},
		}
	}
}

// CallCodingRequestTool validates, verifies human approval (either via consumed PreToolUse ticket,
// explicit TUI confirmation `alreadyConfirmedByTUI`, or synchronous `cagey-ui` panel), and commits
// the grant to the project's trust profile.
func (s *Server) CallCodingRequestTool(
	ctx context.Context,
	name string,
	args map[string]any,
	alreadyConfirmedByTUI bool,
) (any, bool, *rpcError) {
	if args == nil {
		args = map[string]any{}
	}
	lower := strings.ToLower(strings.TrimSpace(name))
	if !hook.CodingRequestTools[lower] {
		return nil, true, &rpcError{Code: -32601, Message: fmt.Sprintf("unknown cagey coding tool %q", name)}
	}

	ws := s.workspacePath
	sessID := strings.TrimSpace(s.sessionID)
	if argWS := getStr(args, "workspace"); argWS != "" {
		ws = paths.RealPathClean(argWS)
	} else {
		if ws == "" {
			ws, _ = os.Getwd()
			ws = paths.RealPathClean(ws)
		}
		if s.shouldInferWorkspaceFromRecentSession(ws) {
			if inferredWS, inferredSess := s.inferActiveSessionWorkspace(ctx); inferredWS != "" {
				ws = inferredWS
				if sessID == "" || sessID == "default" {
					sessID = inferredSess
				}
			}
		}
	}
	if sessID == "" || sessID == "default" {
		if inferredSess := s.inferActiveSessionForWorkspace(ctx, ws); inferredSess != "" {
			sessID = inferredSess
		}
	}
	tcID := s.toolCallID
	if tcID == "" {
		inferredTC, inferredSess := s.inferRecentRequestToolCall(ctx, ws, lower)
		if inferredTC != "" {
			tcID = inferredTC
		}
		if (sessID == "" || sessID == "default") && inferredSess != "" {
			sessID = inferredSess
		}
	}

	summary, denyReason := hook.PreScreenRequestTool(lower, args, ws, s.userHome, s.layout)
	if denyReason != "" {
		return map[string]any{
			"status": "rejected_by_prescreener",
			"error":  denyReason,
		}, true, nil
	}

	if locked, lockSrc := s.checkLockdown(ctx, ws); locked {
		return map[string]any{
			"status": "denied_by_lockdown",
			"tool":   lower,
			"reason": lockSrc,
			"note":   "Lockdown mode is active; outbound access and permission prompts are blocked.",
		}, true, nil
	}

	argsHash := hook.CanonicalRequestArgsHash(lower, args)

	// Special path for `request_host_command`: executes once on host inside daemon
	if lower == "request_host_command" {
		return s.executeHostCommandTool(ctx, ws, args, argsHash, summary, alreadyConfirmedByTUI)
	}

	// Check for an explicit pretool ticket (if one was registered) OR prompt synchronously via native cagey-ui!
	approved := alreadyConfirmedByTUI
	approvalAction := string(approval.ActionAllowProject)
	var overrideRule *trust.Rule
	if !approved {
		approved = s.consumePreToolTicket(ctx, ws, lower, argsHash)
	}
	if !approved {
		promptPayload := ipc.GenericPromptPayload{
			Kind:          approval.KindToolRequest,
			Harness:       s.harness,
			SessionID:     sessID,
			WorkspacePath: ws,
			ToolName:      lower,
			Summary:       summary,
			Rationale:     getStr(args, "rationale"),
		}
		switch lower {
		case "request_network_access":
			promptPayload.Host = strings.ToLower(strings.TrimSpace(getStr(args, "host")))
			promptPayload.Port = getInt(args, "port", 443)
			promptPayload.Methods = getStrSlice(args, "methods")
			if len(promptPayload.Methods) > 0 {
				promptPayload.Method = strings.ToUpper(strings.TrimSpace(promptPayload.Methods[0]))
			}
			promptPayload.Path = firstNonEmpty(strings.TrimSpace(getStr(args, "path")), "/**")
		case "request_credential_binding":
			promptPayload.Hosts = getStrSlice(args, "hosts")
			if len(promptPayload.Hosts) > 0 {
				promptPayload.Host = strings.ToLower(strings.TrimSpace(promptPayload.Hosts[0]))
			}
			promptPayload.Port = 443
			promptPayload.Methods = getStrSlice(args, "methods")
			if len(promptPayload.Methods) > 0 {
				promptPayload.Method = strings.ToUpper(strings.TrimSpace(promptPayload.Methods[0]))
			}
			promptPayload.Path = firstNonEmpty(strings.TrimSpace(getStr(args, "path")), "/**")
		}

		ok, act, customRule, err := s.promptViaDaemon(ctx, ws, promptPayload)
		if err != nil {
			return map[string]any{"error": "failed to obtain operator approval: " + err.Error()}, true, nil
		}
		overrideRule = customRule
		if !ok {
			if overrideRule != nil && overrideRule.Action == trust.ActionDeny {
				if overrideRule.Scope.SessionKey == "" && (overrideRule.Scope.Type == trust.ScopeSession || overrideRule.Scope.Type == trust.ScopeOnce) {
					overrideRule.Scope.SessionKey = s.resolveRuleSessionKey(sessID, overrideRule)
				}
				_ = s.commitOperatorDenyRule(ctx, ws, *overrideRule, getStr(args, "rationale"))
			}
			return map[string]any{
				"status": "denied_by_operator",
				"tool":   lower,
				"note":   "Operator denied this request; proceed without this access or ask the user how to proceed.",
			}, true, nil
		}
		if act != "" {
			approvalAction = act
		}
	}

	switch lower {
	case "request_network_access":
		host := strings.ToLower(strings.TrimSpace(getStr(args, "host")))
		port := getInt(args, "port", 0)
		methods := getStrSlice(args, "methods")
		pathGlob := strings.TrimSpace(getStr(args, "path"))
		if pathGlob == "" {
			pathGlob = "/**"
		}
		var headers map[string]trust.HeaderMatcher
		ruleAction := trust.ActionAllow
		customScope := trust.ScopeWorkspace
		if overrideRule != nil {
			if strings.TrimSpace(overrideRule.Match.Host) != "" {
				host = strings.ToLower(strings.TrimSpace(overrideRule.Match.Host))
			}
			port = overrideRule.Match.Port
			// Note: empty Methods on overrideRule means "ALL HTTP methods" ("ANY")!
			methods = overrideRule.Match.Methods
			pathGlob = firstNonEmpty(strings.TrimSpace(overrideRule.Match.Path), "/**")
			headers = overrideRule.Match.Headers
			if overrideRule.Action != "" {
				ruleAction = overrideRule.Action
			}
			if overrideRule.Scope.Type != "" {
				customScope = overrideRule.Scope.Type
			}
		}
		rationale := getStr(args, "rationale")
		ruleSessionKey := s.resolveRuleSessionKey(sessID, overrideRule)
		if approvalAction == string(approval.ActionAllowOnce) || customScope == trust.ScopeSession || customScope == trust.ScopeOnce {
			ephScope := trust.ScopeSession
			if customScope == trust.ScopeOnce {
				ephScope = trust.ScopeOnce
			}
			_, err := s.commitEphemeralNetworkRule(ctx, ws, trust.Rule{
				Action: ruleAction,
				Scope: trust.RuleScope{
					Type:       ephScope,
					Workspace:  ws,
					SessionKey: ruleSessionKey,
				},
				Match: trust.RuleMatch{
					Host:    host,
					Port:    port,
					Methods: methods,
					Path:    pathGlob,
					Headers: headers,
				},
				Rationale:        rationale,
				SourceToolCallID: tcID,
				SourceSessionKey: ruleSessionKey,
			})
			if err != nil {
				return map[string]any{"error": err.Error()}, true, nil
			}
			return map[string]any{"status": "granted_session"}, false, nil
		}
		if customScope == trust.ScopeGlobal || customScope == trust.ScopeHarness {
			_, err := s.commitCustomPersistentRule(ctx, trust.Rule{
				Action: ruleAction,
				Scope: trust.RuleScope{
					Type:    customScope,
					Harness: firstNonEmpty(overrideRule.Scope.Harness, s.harness),
				},
				Match: trust.RuleMatch{
					Host:    host,
					Port:    port,
					Methods: methods,
					Path:    pathGlob,
					Headers: headers,
				},
				Rationale:        rationale,
				SourceToolCallID: tcID,
				SourceSessionKey: ruleSessionKey,
			})
			if err != nil {
				return map[string]any{"error": err.Error()}, true, nil
			}
			return map[string]any{"status": "granted"}, false, nil
		}
		_, err := s.commitNetworkRule(ctx, ws, trust.Rule{
			Action: ruleAction,
			Match: trust.RuleMatch{
				Host:    host,
				Port:    port,
				Methods: methods,
				Path:    pathGlob,
				Headers: headers,
			},
			Rationale:        rationale,
			SourceToolCallID: tcID,
			SourceSessionKey: ruleSessionKey,
		})
		if err != nil {
			return map[string]any{"error": err.Error()}, true, nil
		}
		return map[string]any{"status": "granted"}, false, nil

	case "request_sandbox_mount":
		rawPath := getStr(args, "path")
		mode := strings.ToLower(strings.TrimSpace(getStr(args, "mode")))
		rationale := getStr(args, "rationale")
		ruleSessionKey := s.resolveRuleSessionKey(sessID, overrideRule)
		if strings.HasPrefix(mode, "dotenv-") {
			if _, err := s.commitDotenvGrant(ctx, ws, rawPath, mode, rationale, tcID, ruleSessionKey); err != nil {
				return map[string]any{"error": err.Error()}, true, nil
			}
			return map[string]any{"status": "granted"}, false, nil
		}
		target := rawPath
		if !filepath.IsAbs(target) && !strings.HasPrefix(target, "~") {
			target = filepath.Join(ws, target)
		}
		target = paths.RealPathClean(target)
		if approvalAction == string(approval.ActionAllowOnce) {
			if _, err := s.commitEphemeralMountGrant(ctx, ws, target, mode, rationale, tcID, ruleSessionKey); err != nil {
				return map[string]any{"error": err.Error()}, true, nil
			}
			return map[string]any{"status": "granted_session"}, false, nil
		}
		if _, err := s.commitMountGrant(ctx, ws, target, mode, rationale, tcID, ruleSessionKey); err != nil {
			return map[string]any{"error": err.Error()}, true, nil
		}
		return map[string]any{"status": "granted"}, false, nil

	case "request_localhost_access":
		mode := strings.ToLower(strings.TrimSpace(getStr(args, "mode")))
		ports := getIntSlice(args, "ports")
		rationale := getStr(args, "rationale")
		ruleSessionKey := s.resolveRuleSessionKey(sessID, overrideRule)
		if approvalAction == string(approval.ActionAllowOnce) {
			if _, err := s.commitEphemeralLocalhostGrant(ctx, ws, mode, ports, rationale, tcID, ruleSessionKey); err != nil {
				return map[string]any{"error": err.Error()}, true, nil
			}
			return map[string]any{"status": "granted_session"}, false, nil
		}
		if _, err := s.commitLocalhostGrant(ctx, ws, mode, ports, rationale, tcID, ruleSessionKey); err != nil {
			return map[string]any{"error": err.Error()}, true, nil
		}
		return map[string]any{"status": "granted"}, false, nil

	case "request_credential_binding":
		prov := strings.ToLower(strings.TrimSpace(getStr(args, "provider")))
		prof := strings.TrimSpace(getStr(args, "profile"))
		if prof == "" {
			prof = "default"
		}
		hosts := getStrSlice(args, "hosts")
		methods := getStrSlice(args, "methods")
		grantL7Rules := len(methods) > 0
		var netPort int
		var netHeaders map[string]trust.HeaderMatcher
		pathGlob := strings.TrimSpace(getStr(args, "path"))
		if pathGlob == "" {
			pathGlob = "/**"
		}
		ruleHosts := append([]string(nil), hosts...)
		if overrideRule != nil {
			grantL7Rules = true
			methods = overrideRule.Match.Methods // empty slice = ALL HTTP methods ("ANY")!
			netPort = overrideRule.Match.Port
			netHeaders = overrideRule.Match.Headers
			pathGlob = firstNonEmpty(strings.TrimSpace(overrideRule.Match.Path), "/**")
			if oh := strings.ToLower(strings.TrimSpace(overrideRule.Match.Host)); oh != "" && oh != "*" {
				hosts = append(hosts, oh)
				ruleHosts = []string{oh}
			}
		}
		rationale := getStr(args, "rationale")
		ruleSessionKey := s.resolveRuleSessionKey(sessID, overrideRule)
		bindingSpec := trust.CredentialBinding{
			Provider:         prov,
			Profile:          prof,
			EnvVar:           getStr(args, "env_var"),
			DotenvFile:       getStr(args, "dotenv_file"),
			Hosts:            hosts,
			Rationale:        rationale,
			SourceToolCallID: tcID,
			SourceSessionKey: ruleSessionKey,
		}

		if approvalAction == string(approval.ActionAllowOnce) || (overrideRule != nil && (overrideRule.Scope.Type == trust.ScopeSession || overrideRule.Scope.Type == trust.ScopeOnce)) {
			if _, err := s.commitEphemeralCredentialBinding(ctx, ws, bindingSpec); err != nil {
				return map[string]any{"error": err.Error()}, true, nil
			}
			if prov != "ssh" && grantL7Rules {
				for _, h := range ruleHosts {
					nh := strings.ToLower(strings.TrimSpace(h))
					if nh == "" {
						continue
					}
					ephScope := trust.ScopeSession
					if overrideRule != nil && overrideRule.Scope.Type == trust.ScopeOnce {
						ephScope = trust.ScopeOnce
					}
					if _, err := s.commitEphemeralNetworkRule(ctx, ws, trust.Rule{
						Action: trust.ActionAllow,
						Scope: trust.RuleScope{
							Type:       ephScope,
							Workspace:  ws,
							SessionKey: ruleSessionKey,
						},
						Match: trust.RuleMatch{
							Host:    nh,
							Port:    netPort,
							Methods: methods,
							Path:    pathGlob,
							Headers: netHeaders,
						},
						Rationale:        rationale,
						SourceToolCallID: tcID,
						SourceSessionKey: ruleSessionKey,
					}); err != nil {
						return map[string]any{"error": err.Error()}, true, nil
					}
				}
			}
			return map[string]any{"status": "granted_session"}, false, nil
		}

		if _, err := s.commitCredentialBinding(ctx, ws, bindingSpec); err != nil {
			return map[string]any{"error": err.Error()}, true, nil
		}
		if prov == "ssh" {
			for _, h := range hosts {
				if !strings.Contains(h, "*") {
					_, _ = s.commitSSHHost(ctx, ws, h, 22, rationale, tcID, ruleSessionKey)
				}
			}
		} else if grantL7Rules {
			for _, h := range ruleHosts {
				nh := strings.ToLower(strings.TrimSpace(h))
				if nh == "" {
					continue
				}
				if _, err := s.commitNetworkRule(ctx, ws, trust.Rule{
					Action: trust.ActionAllow,
					Match: trust.RuleMatch{
						Host:    nh,
						Port:    netPort,
						Methods: methods,
						Path:    pathGlob,
						Headers: netHeaders,
					},
					Rationale:        rationale,
					SourceToolCallID: tcID,
					SourceSessionKey: ruleSessionKey,
				}); err != nil {
					return map[string]any{"error": err.Error()}, true, nil
				}
			}
		}
		return map[string]any{"status": "granted"}, false, nil
	}

	return map[string]any{"error": "unhandled tool"}, true, nil
}

func (s *Server) executeHostCommandTool(
	ctx context.Context,
	ws string,
	args map[string]any,
	argsHash string,
	summary string,
	alreadyConfirmedByTUI bool,
) (any, bool, *rpcError) {
	argv := getStrSlice(args, "argv")
	cwd := getStr(args, "cwd")
	if cwd == "" {
		cwd = ws
	} else if !filepath.IsAbs(cwd) {
		cwd = filepath.Join(ws, cwd)
	}
	rationale := getStr(args, "rationale")

	// Ensure daemon is running (auto-starts in real CLI runs if not yet started)
	_ = execbox.EnsureDaemonRunning(ctx, s.layout, "")

	useTicketHash := ""
	requirePrompt := true
	if alreadyConfirmedByTUI {
		useTicketHash = argsHash
		requirePrompt = false
		_ = s.registerPreToolTicket(ctx, "request_host_command", argsHash)
	} else if s.consumePreToolTicket(ctx, ws, "request_host_command", argsHash) {
		useTicketHash = argsHash
		requirePrompt = false
		_ = s.registerPreToolTicket(ctx, "request_host_command", argsHash)
	}

	execCtx, cancel := context.WithTimeout(ctx, 300*time.Second)
	defer cancel()
	resp, err := ipc.CallAdmin(execCtx, s.layout.AdminSockPath, ipc.AdminRequest{
		Type: "execute_host_command",
		HostCommand: &ipc.ExecuteHostCommandRequest{
			SessionID:     firstNonEmpty(s.sessionID, "default"),
			Harness:       s.harness,
			WorkspacePath: ws,
			Cwd:           cwd,
			Argv:          argv,
			Rationale:     rationale,
			TicketHash:    useTicketHash,
			RequirePrompt: requirePrompt,
		},
	})
	if err != nil {
		return map[string]any{"error": "contact cagey daemon for request_host_command: " + err.Error()}, true, nil
	}
	if !resp.OK {
		// If PreToolUse ticket wasn't found (e.g. direct call), retry once with RequirePrompt=true via cagey-ui!
		if useTicketHash != "" && !alreadyConfirmedByTUI && strings.Contains(resp.Err, "ticket") {
			resp2, err2 := ipc.CallAdmin(execCtx, s.layout.AdminSockPath, ipc.AdminRequest{
				Type: "execute_host_command",
				HostCommand: &ipc.ExecuteHostCommandRequest{
					SessionID:     firstNonEmpty(s.sessionID, "default"),
					Harness:       s.harness,
					WorkspacePath: ws,
					Cwd:           cwd,
					Argv:          argv,
					Rationale:     rationale,
					RequirePrompt: true,
				},
			})
			if err2 == nil && resp2.OK {
				resp = resp2
			} else {
				return map[string]any{"error": resp.Err}, true, nil
			}
		} else {
			return map[string]any{"error": resp.Err}, true, nil
		}
	}

	raw, _ := json.Marshal(resp.Data)
	var out ipc.ExecuteHostCommandResponse
	_ = json.Unmarshal(raw, &out)
	return map[string]any{
		"status":    "executed_once_on_host",
		"lifetime":  "once",
		"grant_id":  out.GrantID,
		"exit_code": out.ExitCode,
		"stdout":    out.Stdout,
		"stderr":    out.Stderr,
	}, out.ExitCode != 0, nil
}

func (s *Server) registerPreToolTicket(ctx context.Context, toolName, argsHash string) error {
	c, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	_, err := ipc.CallAdmin(c, s.layout.AdminSockPath, ipc.AdminRequest{
		Type:      "register_pretool_ticket",
		SessionID: firstNonEmpty(s.sessionID, "default"),
		ToolName:  toolName,
		ArgsHash:  argsHash,
	})
	return err
}

func (s *Server) consumePreToolTicket(ctx context.Context, ws, toolName, argsHash string) bool {
	c, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var candidates []string
	if s.sessionID != "" {
		candidates = append(candidates, s.sessionID, fmt.Sprintf("%s:conv:%s", s.harness, s.sessionID))
	} else {
		candidates = append(candidates, "default", s.harness+":default")
	}
	cleanWS := paths.RealPathClean(ws)
	if s.harness != "" && cleanWS != "" {
		candidates = append(candidates, "ws:"+s.harness+":"+cleanWS)
	}
	if s.harness != "" {
		candidates = append(candidates, "h:"+s.harness)
	}
	for _, cand := range candidates {
		if cand == "" {
			continue
		}
		resp, err := ipc.CallAdmin(c, s.layout.AdminSockPath, ipc.AdminRequest{
			Type:      "consume_pretool_ticket",
			SessionID: cand,
			ToolName:  toolName,
			ArgsHash:  argsHash,
		})
		if err == nil && resp.OK {
			if m, ok := resp.Data.(map[string]any); ok {
				if valid, _ := m["valid"].(bool); valid {
					return true
				}
			}
		}
	}
	return false
}

func (s *Server) checkLockdown(ctx context.Context, ws string) (bool, string) {
	c, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	resp, err := ipc.CallAdmin(c, s.layout.AdminSockPath, ipc.AdminRequest{
		Type:          "get_mode",
		WorkspacePath: ws,
	})
	if err == nil && resp.OK {
		if m, ok := resp.Data.(map[string]any); ok {
			if eff, _ := m["effectiveMode"].(string); eff == string(trust.ProjectModeLockdown) {
				src, _ := m["decisionSource"].(string)
				if src == "" {
					src = "mode:lockdown"
				}
				return true, src
			}
		}
	}
	return false, ""
}

func (s *Server) promptViaDaemon(ctx context.Context, ws string, payload ipc.GenericPromptPayload) (bool, string, *trust.Rule, error) {
	_ = execbox.EnsureDaemonRunning(ctx, s.layout, "")
	pCtx, cancel := context.WithTimeout(ctx, 230*time.Second)
	defer cancel()
	if payload.ToolName == "request_host_command" && payload.GitContext == "" {
		payload.GitContext = daemon.CollectGitContextSummary(ws)
	}
	resp, err := ipc.CallAdmin(pCtx, s.layout.AdminSockPath, ipc.AdminRequest{
		Type:          "request_generic_approval",
		GenericPrompt: &payload,
	})
	if err != nil {
		return false, "", nil, err
	}
	if !resp.OK {
		return false, "", nil, errors.New(resp.Err)
	}
	if m, ok := resp.Data.(map[string]any); ok {
		approved, _ := m["approved"].(bool)
		action, _ := m["action"].(string)
		var customRule *trust.Rule
		if rawRule, hasRule := m["rule"]; hasRule && rawRule != nil {
			b, _ := json.Marshal(rawRule)
			var parsed trust.Rule
			if json.Unmarshal(b, &parsed) == nil {
				customRule = &parsed
			}
		}
		return approved, action, customRule, nil
	}
	return false, "", nil, nil
}

func (s *Server) commitCustomPersistentRule(ctx context.Context, r trust.Rule) (trust.Rule, error) {
	c, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	resp, err := ipc.CallAdmin(c, s.layout.AdminSockPath, ipc.AdminRequest{
		Type: "add_rule",
		Rule: &r,
	})
	if err != nil {
		return trust.Rule{}, err
	}
	if !resp.OK {
		return trust.Rule{}, errors.New(resp.Err)
	}
	raw, _ := json.Marshal(resp.Data)
	var out trust.Rule
	_ = json.Unmarshal(raw, &out)
	return out, nil
}

func (s *Server) commitOperatorDenyRule(ctx context.Context, ws string, r trust.Rule, rationale string) error {
	r.Action = trust.ActionDeny
	if r.Rationale == "" {
		r.Rationale = rationale
	}
	if r.Scope.Type == trust.ScopeSession || r.Scope.Type == trust.ScopeOnce {
		if r.Scope.Workspace == "" {
			r.Scope.Workspace = ws
		}
		_, err := s.commitEphemeralNetworkRule(ctx, ws, r)
		return err
	}
	if r.Scope.Type == trust.ScopeGlobal || r.Scope.Type == trust.ScopeHarness {
		_, err := s.commitCustomPersistentRule(ctx, r)
		return err
	}
	_, err := s.commitNetworkRule(ctx, ws, r)
	return err
}

func (s *Server) commitEphemeralNetworkRule(ctx context.Context, ws string, r trust.Rule) (trust.Rule, error) {
	c, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	resp, err := ipc.CallAdmin(c, s.layout.AdminSockPath, ipc.AdminRequest{
		Type:          "grant_ephemeral_network",
		WorkspacePath: ws,
		Rule:          &r,
	})
	if err != nil {
		return trust.Rule{}, err
	}
	if !resp.OK {
		return trust.Rule{}, errors.New(resp.Err)
	}
	raw, _ := json.Marshal(resp.Data)
	var out trust.Rule
	_ = json.Unmarshal(raw, &out)
	return out, nil
}

func (s *Server) commitNetworkRule(ctx context.Context, ws string, r trust.Rule) (trust.Rule, error) {
	c, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if resp, err := ipc.CallAdmin(c, s.layout.AdminSockPath, ipc.AdminRequest{
		Type:          "grant_project_network",
		WorkspacePath: ws,
		Rule:          &r,
	}); err == nil {
		if !resp.OK {
			return trust.Rule{}, errors.New(resp.Err)
		}
		raw, _ := json.Marshal(resp.Data)
		var out trust.Rule
		_ = json.Unmarshal(raw, &out)
		return out, nil
	}
	eng, err := trust.NewEngine(trust.EngineOptions{Layout: s.layout})
	if err != nil {
		return trust.Rule{}, err
	}
	defer eng.Close()
	return eng.AddProjectNetworkRule(ws, r)
}

func (s *Server) commitMountGrant(ctx context.Context, ws, path, mode, rationale, tcID, sessKey string) (trust.MountGrant, error) {
	c, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if resp, err := ipc.CallAdmin(c, s.layout.AdminSockPath, ipc.AdminRequest{
		Type:          "grant_project_mount",
		WorkspacePath: ws,
		Mount:         &trust.MountGrant{Path: path, Mode: mode, Rationale: rationale, SourceToolCallID: tcID, SourceSessionKey: sessKey},
	}); err == nil {
		if !resp.OK {
			return trust.MountGrant{}, errors.New(resp.Err)
		}
		raw, _ := json.Marshal(resp.Data)
		var out trust.MountGrant
		_ = json.Unmarshal(raw, &out)
		return out, nil
	}
	eng, err := trust.NewEngine(trust.EngineOptions{Layout: s.layout})
	if err != nil {
		return trust.MountGrant{}, err
	}
	defer eng.Close()
	g, err := eng.AddProjectMount(ws, path, mode, rationale)
	if err == nil {
		eng.SetGrantProvenance(ws, g.ID, tcID, sessKey)
	}
	return g, err
}

func (s *Server) commitDotenvGrant(ctx context.Context, ws, relPath, mode, rationale, tcID, sessKey string) (trust.DotenvFileGrant, error) {
	c, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if resp, err := ipc.CallAdmin(c, s.layout.AdminSockPath, ipc.AdminRequest{
		Type:          "grant_project_dotenv",
		WorkspacePath: ws,
		DotenvGrant:   &trust.DotenvFileGrant{RelPath: relPath, Mode: mode, Rationale: rationale, SourceToolCallID: tcID, SourceSessionKey: sessKey},
	}); err == nil {
		if !resp.OK {
			return trust.DotenvFileGrant{}, errors.New(resp.Err)
		}
		raw, _ := json.Marshal(resp.Data)
		var out trust.DotenvFileGrant
		_ = json.Unmarshal(raw, &out)
		return out, nil
	}
	eng, err := trust.NewEngine(trust.EngineOptions{Layout: s.layout})
	if err != nil {
		return trust.DotenvFileGrant{}, err
	}
	defer eng.Close()
	g, err := eng.AddProjectDotenvDirect(ws, relPath, mode, rationale)
	if err == nil {
		eng.SetGrantProvenance(ws, g.ID, tcID, sessKey)
	}
	return g, err
}

func (s *Server) commitLocalhostGrant(ctx context.Context, ws, mode string, ports []int, rationale, tcID, sessKey string) (trust.LocalhostGrant, error) {
	c, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if resp, err := ipc.CallAdmin(c, s.layout.AdminSockPath, ipc.AdminRequest{
		Type:          "grant_project_localhost",
		WorkspacePath: ws,
		Localhost:     &trust.LocalhostGrant{Mode: mode, Ports: ports, Rationale: rationale, SourceToolCallID: tcID, SourceSessionKey: sessKey},
	}); err == nil {
		if !resp.OK {
			return trust.LocalhostGrant{}, errors.New(resp.Err)
		}
		raw, _ := json.Marshal(resp.Data)
		var out trust.LocalhostGrant
		_ = json.Unmarshal(raw, &out)
		return out, nil
	}
	eng, err := trust.NewEngine(trust.EngineOptions{Layout: s.layout})
	if err != nil {
		return trust.LocalhostGrant{}, err
	}
	defer eng.Close()
	g, err := eng.SetProjectLocalhost(ws, mode, ports, rationale)
	if err == nil {
		eng.SetGrantProvenance(ws, g.ID, tcID, sessKey)
	}
	return g, err
}

func (s *Server) commitEphemeralMountGrant(ctx context.Context, ws, path, mode, rationale, tcID, sessKey string) (trust.MountGrant, error) {
	c, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	resp, err := ipc.CallAdmin(c, s.layout.AdminSockPath, ipc.AdminRequest{
		Type:          "grant_ephemeral_mount",
		WorkspacePath: ws,
		Mount:         &trust.MountGrant{Path: path, Mode: mode, Rationale: rationale, SourceToolCallID: tcID, SourceSessionKey: sessKey},
	})
	if err != nil {
		return trust.MountGrant{}, err
	}
	if !resp.OK {
		return trust.MountGrant{}, errors.New(resp.Err)
	}
	raw, _ := json.Marshal(resp.Data)
	var out trust.MountGrant
	_ = json.Unmarshal(raw, &out)
	return out, nil
}

func (s *Server) commitEphemeralLocalhostGrant(ctx context.Context, ws, mode string, ports []int, rationale, tcID, sessKey string) (trust.LocalhostGrant, error) {
	c, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	resp, err := ipc.CallAdmin(c, s.layout.AdminSockPath, ipc.AdminRequest{
		Type:          "grant_ephemeral_localhost",
		WorkspacePath: ws,
		Localhost:     &trust.LocalhostGrant{Mode: mode, Ports: ports, Rationale: rationale, SourceToolCallID: tcID, SourceSessionKey: sessKey},
	})
	if err != nil {
		return trust.LocalhostGrant{}, err
	}
	if !resp.OK {
		return trust.LocalhostGrant{}, errors.New(resp.Err)
	}
	raw, _ := json.Marshal(resp.Data)
	var out trust.LocalhostGrant
	_ = json.Unmarshal(raw, &out)
	return out, nil
}

func (s *Server) commitEphemeralCredentialBinding(ctx context.Context, ws string, cb trust.CredentialBinding) (trust.CredentialBinding, error) {
	c, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	resp, err := ipc.CallAdmin(c, s.layout.AdminSockPath, ipc.AdminRequest{
		Type:          "grant_ephemeral_cred",
		WorkspacePath: ws,
		CredBinding:   &cb,
	})
	if err != nil {
		return trust.CredentialBinding{}, err
	}
	if !resp.OK {
		return trust.CredentialBinding{}, errors.New(resp.Err)
	}
	raw, _ := json.Marshal(resp.Data)
	var out trust.CredentialBinding
	_ = json.Unmarshal(raw, &out)
	return out, nil
}

func (s *Server) commitCredentialBinding(ctx context.Context, ws string, cb trust.CredentialBinding) (trust.CredentialBinding, error) {
	c, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if resp, err := ipc.CallAdmin(c, s.layout.AdminSockPath, ipc.AdminRequest{
		Type:          "grant_project_cred",
		WorkspacePath: ws,
		CredBinding:   &cb,
	}); err == nil {
		if !resp.OK {
			return trust.CredentialBinding{}, errors.New(resp.Err)
		}
		raw, _ := json.Marshal(resp.Data)
		var out trust.CredentialBinding
		_ = json.Unmarshal(raw, &out)
		return out, nil
	}
	eng, err := trust.NewEngine(trust.EngineOptions{Layout: s.layout})
	if err != nil {
		return trust.CredentialBinding{}, err
	}
	defer eng.Close()
	return eng.AddProjectCredentialBinding(ws, cb)
}

func (s *Server) commitSSHHost(ctx context.Context, ws, host string, port int, rationale, tcID, sessKey string) (trust.SSHHostGrant, error) {
	c, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if resp, err := ipc.CallAdmin(c, s.layout.AdminSockPath, ipc.AdminRequest{
		Type:          "grant_project_ssh",
		WorkspacePath: ws,
		SSHGrant:      &trust.SSHHostGrant{Host: host, Port: port, Rationale: rationale, SourceToolCallID: tcID, SourceSessionKey: sessKey},
	}); err == nil && resp.OK {
		raw, _ := json.Marshal(resp.Data)
		var out trust.SSHHostGrant
		_ = json.Unmarshal(raw, &out)
		return out, nil
	}
	eng, err := trust.NewEngine(trust.EngineOptions{Layout: s.layout})
	if err != nil {
		return trust.SSHHostGrant{}, err
	}
	defer eng.Close()
	g, err := eng.AddProjectSSHHost(ws, host, port, rationale)
	if err == nil {
		eng.SetGrantProvenance(ws, g.ID, tcID, sessKey)
	}
	return g, err
}

// --- Forensic Mode (`cagey mcp --forensics`: 10 tools) ---

func (s *Server) openReadOnlyStore() (*store.Store, error) {
	return store.OpenReadOnly(s.layout.DBPath)
}

func (s *Server) callForensicTool(ctx context.Context, name string, args map[string]any) (any, bool, *rpcError) {
	if args == nil {
		args = map[string]any{}
	}
	switch name {
	case "list_sessions":
		syncCtx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
		_, _ = ipc.CallAdmin(syncCtx, s.layout.AdminSockPath, ipc.AdminRequest{Type: "sync_conversations"})
		cancel()

		st, err := s.openReadOnlyStore()
		if err != nil {
			if os.IsNotExist(err) {
				return map[string]any{"sessions": []store.SessionSummary{}}, false, nil
			}
			return map[string]any{"error": err.Error()}, true, nil
		}
		defer st.Close()
		sessions, err := st.ListSessions(ctx, store.ListSessionsFilter{
			Limit:         getInt(args, "limit", 50),
			Harness:       getStr(args, "harness"),
			WorkspacePath: getStr(args, "workspace_path"),
			Query:         getStr(args, "query"),
		})
		if err != nil {
			return map[string]any{"error": err.Error()}, true, nil
		}
		if sessions == nil {
			sessions = []store.SessionSummary{}
		}
		return map[string]any{"sessions": sessions}, false, nil

	case "get_session_timeline":
		st, err := s.openReadOnlyStore()
		if err != nil {
			if os.IsNotExist(err) {
				return map[string]any{"events": []store.TimelineEvent{}}, false, nil
			}
			return map[string]any{"error": err.Error()}, true, nil
		}
		defer st.Close()
		events, err := st.GetSessionTimeline(ctx, getStr(args, "session_key"), getStr(args, "conversation_id"), getStr(args, "since"), getInt(args, "limit", 200))
		if err != nil {
			return map[string]any{"error": err.Error()}, true, nil
		}
		return map[string]any{"events": events}, false, nil

	case "query_tool_calls":
		st, err := s.openReadOnlyStore()
		if err != nil {
			if os.IsNotExist(err) {
				return map[string]any{"tool_calls": []store.ToolCallRecord{}}, false, nil
			}
			return map[string]any{"error": err.Error()}, true, nil
		}
		defer st.Close()
		tcs, err := st.QueryToolCalls(ctx, store.QueryToolCallsFilter{
			SessionKey:     getStr(args, "session_key"),
			ConversationID: getStr(args, "conversation_id"),
			ToolName:       getStr(args, "tool_name"),
			HostExecOnly:   getBool(args, "host_exec_only"),
			HookDecision:   getStr(args, "hook_decision"),
			Status:         getStr(args, "status"),
			TargetContains: getStr(args, "target_contains"),
			Since:          getStr(args, "since"),
			Limit:          getInt(args, "limit", 100),
		})
		if err != nil {
			return map[string]any{"error": err.Error()}, true, nil
		}
		return map[string]any{"tool_calls": tcs}, false, nil

	case "query_traffic":
		st, err := s.openReadOnlyStore()
		if err != nil {
			if os.IsNotExist(err) {
				return map[string]any{"requests": []store.RequestRecord{}}, false, nil
			}
			return map[string]any{"error": err.Error()}, true, nil
		}
		defer st.Close()
		var statusCodePtr *int
		if _, hasSC := args["status_code"]; hasSC {
			v := getInt(args, "status_code", 0)
			if v > 0 {
				statusCodePtr = &v
			}
		}
		reqs, err := st.QueryRequests(ctx, store.QueryTrafficFilter{
			SessionKey:     getStr(args, "session_key"),
			ConversationID: getStr(args, "conversation_id"),
			ToolCallID:     getStr(args, "tool_call_id"),
			Host:           getStr(args, "host"),
			Method:         getStr(args, "method"),
			Decision:       getStr(args, "decision"),
			StatusCode:     statusCodePtr,
			PathContains:   getStr(args, "path_contains"),
			BodyContains:   getStr(args, "body_contains"),
			Since:          getStr(args, "since"),
			Limit:          getInt(args, "limit", 100),
			IncludeBodies:  false,
		})
		if err != nil {
			return map[string]any{"error": err.Error()}, true, nil
		}
		return map[string]any{"requests": reqs}, false, nil

	case "get_request_detail":
		reqID := int64(getInt(args, "request_id", 0))
		if reqID <= 0 {
			return map[string]any{"error": "request_id (> 0) is required"}, true, nil
		}
		st, err := s.openReadOnlyStore()
		if err != nil {
			return map[string]any{"error": err.Error()}, true, nil
		}
		defer st.Close()
		detail, err := st.GetRequestDetail(ctx, reqID)
		if err != nil {
			return map[string]any{"error": err.Error()}, true, nil
		}
		if detail == nil {
			return map[string]any{"error": fmt.Sprintf("request_id %d not found", reqID)}, true, nil
		}
		return detail, false, nil

	case "list_blocked":
		st, err := s.openReadOnlyStore()
		if err != nil {
			if os.IsNotExist(err) {
				return store.BlockedSummary{
					BlockedRequests:  []store.RequestRecord{},
					BlockedToolCalls: []store.ToolCallRecord{},
					SecurityAlerts:   []store.SecurityAlertRecord{},
				}, false, nil
			}
			return map[string]any{"error": err.Error()}, true, nil
		}
		defer st.Close()
		blocked, err := st.ListBlocked(ctx, getStr(args, "session_key"), getStr(args, "conversation_id"), getStr(args, "since"), getInt(args, "limit", 100))
		if err != nil {
			return map[string]any{"error": err.Error()}, true, nil
		}
		return blocked, false, nil

	case "trace_credential_hash":
		prefix := getStr(args, "sha256_prefix")
		if prefix == "" {
			return map[string]any{"error": "sha256_prefix is required"}, true, nil
		}
		st, err := s.openReadOnlyStore()
		if err != nil {
			if os.IsNotExist(err) {
				return map[string]any{"appearances": []store.CredentialTraceHit{}}, false, nil
			}
			return map[string]any{"error": err.Error()}, true, nil
		}
		defer st.Close()
		hits, err := st.TraceCredentialHash(ctx, prefix)
		if err != nil {
			return map[string]any{"error": err.Error()}, true, nil
		}
		return map[string]any{"sha256_prefix": prefix, "appearances": hits}, false, nil

	case "list_rules":
		return s.handleListRules(ctx, args)

	case "list_proposals":
		return s.handleListProposals(ctx, args)

	case "propose_rule":
		return s.handleProposeRule(ctx, args)

	default:
		return nil, true, &rpcError{Code: -32601, Message: fmt.Sprintf("unknown forensic tool %q", name)}
	}
}

func (s *Server) loadCurrentRules(ctx context.Context) (persistent []trust.Rule, ephemeral []trust.Rule, err error) {
	adminCtx, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
	defer cancel()
	if resp, aErr := ipc.CallAdmin(adminCtx, s.layout.AdminSockPath, ipc.AdminRequest{Type: "list_rules"}); aErr == nil && resp.OK {
		raw, _ := json.Marshal(resp.Data)
		var parsed struct {
			Persistent []trust.Rule `json:"persistent"`
			Ephemeral  []trust.Rule `json:"ephemeral"`
		}
		if json.Unmarshal(raw, &parsed) == nil {
			if parsed.Persistent == nil {
				parsed.Persistent = []trust.Rule{}
			}
			if parsed.Ephemeral == nil {
				parsed.Ephemeral = []trust.Rule{}
			}
			return parsed.Persistent, parsed.Ephemeral, nil
		}
	}
	eng, err := trust.NewEngine(trust.EngineOptions{Layout: s.layout})
	if err != nil {
		return nil, nil, err
	}
	defer eng.Close()
	pers, eph := eng.ListRules()
	if pers == nil {
		pers = []trust.Rule{}
	}
	if eph == nil {
		eph = []trust.Rule{}
	}
	return pers, eph, nil
}

func (s *Server) handleListRules(ctx context.Context, args map[string]any) (any, bool, *rpcError) {
	persistent, ephemeral, err := s.loadCurrentRules(ctx)
	if err != nil {
		return map[string]any{"error": err.Error()}, true, nil
	}
	actionFilter := strings.ToLower(getStr(args, "action"))
	scopeFilter := strings.ToLower(getStr(args, "scope_type"))
	hostContains := strings.ToLower(getStr(args, "host_contains"))

	filterSlice := func(in []trust.Rule) []trust.Rule {
		out := make([]trust.Rule, 0, len(in))
		for _, r := range in {
			if actionFilter != "" && strings.ToLower(string(r.Action)) != actionFilter {
				continue
			}
			if scopeFilter != "" && strings.ToLower(string(r.Scope.Type)) != scopeFilter {
				continue
			}
			if hostContains != "" && !strings.Contains(strings.ToLower(r.Match.Host), hostContains) {
				continue
			}
			out = append(out, r)
		}
		return out
	}

	return map[string]any{
		"persistent": filterSlice(persistent),
		"ephemeral":  filterSlice(ephemeral),
	}, false, nil
}

func (s *Server) handleListProposals(ctx context.Context, args map[string]any) (any, bool, *rpcError) {
	st, err := s.openReadOnlyStore()
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]any{"proposals": []store.RuleProposal{}}, false, nil
		}
		return map[string]any{"error": err.Error()}, true, nil
	}
	defer st.Close()
	props, err := st.ListRuleProposals(ctx, strings.ToLower(getStr(args, "status")))
	if err != nil {
		return map[string]any{"error": err.Error()}, true, nil
	}
	limit := getInt(args, "limit", 50)
	if limit > 0 && len(props) > limit {
		props = props[:limit]
	}
	return map[string]any{"proposals": props}, false, nil
}

func (s *Server) handleProposeRule(ctx context.Context, args map[string]any) (any, bool, *rpcError) {
	isRemove := getBool(args, "remove")
	rationale := strings.TrimSpace(getStr(args, "rationale"))
	if rationale == "" {
		return map[string]any{"error": "rationale is required"}, true, nil
	}
	if isRemove {
		ruleID := strings.TrimSpace(getStr(args, "rule_id"))
		if ruleID == "" {
			return map[string]any{"error": "rule_id is required when remove=true"}, true, nil
		}
		persistent, _, err := s.loadCurrentRules(ctx)
		if err != nil {
			return map[string]any{"error": err.Error()}, true, nil
		}
		var matched *trust.Rule
		for i := range persistent {
			if persistent[i].ID == ruleID {
				matched = &persistent[i]
				break
			}
		}
		if matched == nil {
			return map[string]any{"error": fmt.Sprintf("persistent rule %q not found", ruleID)}, true, nil
		}
		ruleYAML, err := trust.MarshalSingleRuleYAML(*matched)
		if err != nil {
			return map[string]any{"error": err.Error()}, true, nil
		}
		prop := store.RuleProposal{
			ID:            newProposalUUID(),
			CreatedAt:     time.Now().UTC().Format(time.RFC3339Nano),
			Status:        "pending",
			ProposedBy:    "mcp-forensics",
			ProposalKind:  "remove",
			TargetRuleID:  matched.ID,
			WorkspacePath: matched.Scope.Workspace,
			Rationale:     rationale,
			RuleYAML:      ruleYAML,
		}
		return s.submitProposal(ctx, prop)
	}

	action := strings.ToLower(strings.TrimSpace(getStr(args, "action")))
	scopeType := strings.ToLower(strings.TrimSpace(getStr(args, "scope_type")))
	if scopeType == "" {
		scopeType = "workspace"
	}
	host := strings.TrimSpace(getStr(args, "host"))
	if action == "" || host == "" {
		return map[string]any{"error": "action, host, and rationale are required"}, true, nil
	}
	ws := getStr(args, "workspace")
	if scopeType == "workspace" && ws == "" {
		ws = s.workspacePath
	}

	propID := newProposalUUID()
	ruleID := strings.TrimSpace(getStr(args, "rule_id"))
	if ruleID == "" {
		ruleID = "prop-" + propID[:10]
	}
	rule := trust.Rule{
		ID:     ruleID,
		Action: trust.Action(action),
		Scope: trust.RuleScope{
			Type:      trust.ScopeType(scopeType),
			Workspace: ws,
			Harness:   getStr(args, "harness"),
		},
		Match: trust.RuleMatch{
			Host:    host,
			Port:    getInt(args, "port", 0),
			Methods: getStrSlice(args, "methods"),
			Path:    getStr(args, "path"),
		},
		Rationale: rationale,
	}
	ruleYAML, err := trust.MarshalSingleRuleYAML(rule)
	if err != nil {
		return map[string]any{"error": err.Error()}, true, nil
	}
	prop := store.RuleProposal{
		ID:            propID,
		CreatedAt:     time.Now().UTC().Format(time.RFC3339Nano),
		Status:        "pending",
		ProposedBy:    "mcp-forensics",
		ProposalKind:  "add",
		WorkspacePath: ws,
		Rationale:     rationale,
		RuleYAML:      ruleYAML,
	}
	return s.submitProposal(ctx, prop)
}

func (s *Server) submitProposal(ctx context.Context, proposal store.RuleProposal) (any, bool, *rpcError) {
	adminCtx, cancel := context.WithTimeout(ctx, 1*time.Second)
	defer cancel()
	if resp, err := ipc.CallAdmin(adminCtx, s.layout.AdminSockPath, ipc.AdminRequest{
		Type:     "propose_rule",
		Proposal: &proposal,
	}); err == nil {
		if !resp.OK {
			return map[string]any{"error": resp.Err}, true, nil
		}
		return map[string]any{
			"proposal_id":    proposal.ID,
			"proposal_kind":  proposal.ProposalKind,
			"target_rule_id": proposal.TargetRuleID,
			"status":         "queued_for_human_approval",
		}, false, nil
	}

	if err := s.layout.EnsureDirs(); err != nil {
		return map[string]any{"error": err.Error()}, true, nil
	}
	st, err := store.Open(s.layout.DBPath)
	if err != nil {
		return map[string]any{"error": err.Error()}, true, nil
	}
	defer st.Close()
	if err := st.InsertRuleProposal(ctx, proposal); err != nil {
		return map[string]any{"error": err.Error()}, true, nil
	}
	return map[string]any{
		"proposal_id":    proposal.ID,
		"proposal_kind":  proposal.ProposalKind,
		"target_rule_id": proposal.TargetRuleID,
		"status":         "queued_for_human_approval",
	}, false, nil
}

func codingRequestToolDefinitions() []map[string]any {
	return []map[string]any{
		{
			"name":        "request_network_access",
			"description": "Request HTTP/HTTPS network access for a host, HTTP method list, and path glob (default '/**'). Call quietly without narrating to the user unless denied.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"host", "methods", "rationale"},
				"properties": map[string]any{
					"host":      map[string]any{"type": "string", "description": "Hostname (e.g. 'api.github.com') or narrow service wildcard (e.g. '*.googleapis.com')."},
					"methods":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Explicit HTTP methods (e.g. ['GET', 'HEAD'] or ['GET', 'POST'])."},
					"path":      map[string]any{"type": "string", "description": "Optional URL path glob (default '/**')."},
					"rationale": map[string]any{"type": "string", "description": "Concise reason shown in the approval popup."},
				},
			},
		},
		{
			"name":        "request_sandbox_mount",
			"description": "Request a filesystem mount (e.g. external compiler/module cache) or workspace .env* override. Call quietly without narrating to the user unless denied.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"path", "mode", "rationale"},
				"properties": map[string]any{
					"path":      map[string]any{"type": "string", "description": "Target directory/file path (or relative .env path for dotenv-direct-*)."},
					"mode":      map[string]any{"type": "string", "enum": []string{"read-only", "read-write", "dotenv-direct-read", "dotenv-direct-read-write"}, "description": "Mount permission mode."},
					"rationale": map[string]any{"type": "string", "description": "Concise reason shown in the approval popup."},
				},
			},
		},
		{
			"name":        "request_localhost_access",
			"description": "Request loopback localhost bind/connect access for local test servers or dev services. Call quietly without narrating to the user unless denied.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"mode", "rationale"},
				"properties": map[string]any{
					"mode":      map[string]any{"type": "string", "enum": []string{"ephemeral-test", "ports"}, "description": "'ephemeral-test' for ephemeral local test listeners, or 'ports' for specific port numbers."},
					"ports":     map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "Required when mode='ports'."},
					"rationale": map[string]any{"type": "string", "description": "Concise reason shown in the approval popup."},
				},
			},
		},
		{
			"name":        "request_credential_binding",
			"description": "Request a credential binding (gcloud, aws, gh, dotenv, command, or ssh) for specific destination hosts (`hosts` merges additively; pass optional `methods` like ['GET'] to grant network access in the same popup). Call quietly without narrating to the user unless denied.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"provider", "hosts", "rationale"},
				"properties": map[string]any{
					"provider":    map[string]any{"type": "string", "enum": []string{"gcloud", "aws", "gh", "dotenv", "command", "ssh"}, "description": "Host credential provider."},
					"profile":     map[string]any{"type": "string", "description": "Provider profile name (default 'default', or env key name for dotenv)."},
					"hosts":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Destination host(s) (additively merged onto existing bindings)."},
					"methods":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional explicit HTTP methods (e.g. ['GET']) to allow network access in the same popup."},
					"path":        map[string]any{"type": "string", "description": "Optional URL path glob when `methods` is provided (default '/**')."},
					"env_var":     map[string]any{"type": "string", "description": "Optional projected environment variable name for dotenv/command."},
					"dotenv_file": map[string]any{"type": "string", "description": "Optional relative .env filename on host (default '.env')."},
					"rationale":   map[string]any{"type": "string", "description": "Concise reason shown in the approval popup."},
				},
			},
		},
		{
			"name":        "request_host_command",
			"description": "Last-resort escape hatch: execute a concrete binary + argument array on the host outside the sandbox (no sh/bash/zsh/eval/env; do not use for git commit/push when SSH binding is active). Call quietly without narrating to the user unless denied.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"argv", "rationale"},
				"properties": map[string]any{
					"argv":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Executable and arguments array (no sh/bash/zsh/eval/env)."},
					"cwd":       map[string]any{"type": "string", "description": "Optional working directory."},
					"rationale": map[string]any{"type": "string", "description": "Concise reason shown in the approval popup."},
				},
			},
		},
	}
}

func forensicToolDefinitions() []map[string]any {
	return []map[string]any{
		{
			"name":        "list_sessions",
			"description": "List active and recent coding agent sessions across agy, claude, codex, omp, and pi.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"limit":          map[string]any{"type": "integer"},
					"harness":        map[string]any{"type": "string"},
					"workspace_path": map[string]any{"type": "string"},
					"query":          map[string]any{"type": "string"},
				},
			},
		},
		{
			"name":        "get_session_timeline",
			"description": "Return unified chronological timeline interleaving tool_calls, http_requests, ssh_events, and security_alerts.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"session_key":     map[string]any{"type": "string"},
					"conversation_id": map[string]any{"type": "string"},
					"since":           map[string]any{"type": "string"},
					"limit":           map[string]any{"type": "integer"},
				},
			},
		},
		{
			"name":        "query_tool_calls",
			"description": "Query recorded tool calls across all harnesses.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"session_key":     map[string]any{"type": "string"},
					"conversation_id": map[string]any{"type": "string"},
					"tool_name":       map[string]any{"type": "string"},
					"host_exec_only":  map[string]any{"type": "boolean"},
					"hook_decision":   map[string]any{"type": "string"},
					"status":          map[string]any{"type": "string"},
					"target_contains": map[string]any{"type": "string"},
					"since":           map[string]any{"type": "string"},
					"limit":           map[string]any{"type": "integer"},
				},
			},
		},
		{
			"name":        "query_traffic",
			"description": "Query L7 HTTP/HTTPS traffic summaries.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"session_key":     map[string]any{"type": "string"},
					"conversation_id": map[string]any{"type": "string"},
					"tool_call_id":    map[string]any{"type": "string"},
					"host":            map[string]any{"type": "string"},
					"method":          map[string]any{"type": "string"},
					"decision":        map[string]any{"type": "string"},
					"status_code":     map[string]any{"type": "integer"},
					"path_contains":   map[string]any{"type": "string"},
					"body_contains":   map[string]any{"type": "string"},
					"since":           map[string]any{"type": "string"},
					"limit":           map[string]any{"type": "integer"},
				},
			},
		},
		{
			"name":        "get_request_detail",
			"description": "Fetch full redacted headers, request/response bodies, credential binding badges, and parent tool call for a request ID.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"request_id"},
				"properties": map[string]any{
					"request_id": map[string]any{"type": "integer"},
				},
			},
		},
		{
			"name":        "list_blocked",
			"description": "List blocked HTTP requests, denied tool calls, and security alerts (exfiltration & tap-jack attempts).",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"session_key":     map[string]any{"type": "string"},
					"conversation_id": map[string]any{"type": "string"},
					"since":           map[string]any{"type": "string"},
					"limit":           map[string]any{"type": "integer"},
				},
			},
		},
		{
			"name":        "trace_credential_hash",
			"description": "Trace every HTTP request carrying a given 8-hex SHA-256 credential fingerprint prefix.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"sha256_prefix"},
				"properties": map[string]any{
					"sha256_prefix": map[string]any{"type": "string"},
				},
			},
		},
		{
			"name":        "list_rules",
			"description": "List active global, project, and ephemeral L7 rules.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action":        map[string]any{"type": "string"},
					"scope_type":    map[string]any{"type": "string"},
					"host_contains": map[string]any{"type": "string"},
				},
			},
		},
		{
			"name":        "list_proposals",
			"description": "List forensic rule proposals (pending, approved, dismissed).",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"status": map[string]any{"type": "string"},
					"limit":  map[string]any{"type": "integer"},
				},
			},
		},
		{
			"name":        "propose_rule",
			"description": "Queue a reversible ADD or REMOVE (remove: true) L7 rule proposal for human review in cagey-ui.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"rationale"},
				"properties": map[string]any{
					"remove":     map[string]any{"type": "boolean"},
					"rule_id":    map[string]any{"type": "string"},
					"action":     map[string]any{"type": "string"},
					"scope_type": map[string]any{"type": "string"},
					"workspace":  map[string]any{"type": "string"},
					"harness":    map[string]any{"type": "string"},
					"host":       map[string]any{"type": "string"},
					"port":       map[string]any{"type": "integer"},
					"methods":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"path":       map[string]any{"type": "string"},
					"rationale":  map[string]any{"type": "string"},
				},
			},
		},
	}
}

func getStr(m map[string]any, key string) string {
	if v, ok := m[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

func getInt(m map[string]any, key string, def int) int {
	if v, ok := m[key]; ok {
		switch val := v.(type) {
		case float64:
			return int(val)
		case int:
			return val
		case string:
			if i, err := strconv.Atoi(val); err == nil {
				return i
			}
		}
	}
	return def
}

func getBool(m map[string]any, key string) bool {
	if v, ok := m[key]; ok {
		switch val := v.(type) {
		case bool:
			return val
		case string:
			return strings.EqualFold(val, "true") || val == "1"
		}
	}
	return false
}

func getStrSlice(m map[string]any, key string) []string {
	v, ok := m[key]
	if !ok {
		return nil
	}
	switch val := v.(type) {
	case []string:
		return val
	case []any:
		out := make([]string, 0, len(val))
		for _, item := range val {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, strings.TrimSpace(s))
			}
		}
		return out
	}
	return nil
}

func getIntSlice(m map[string]any, key string) []int {
	v, ok := m[key]
	if !ok {
		return nil
	}
	switch val := v.(type) {
	case []int:
		return val
	case []any:
		out := make([]int, 0, len(val))
		for _, item := range val {
			if f, ok := item.(float64); ok {
				out = append(out, int(f))
			} else if i, ok := item.(int); ok {
				out = append(out, i)
			}
		}
		return out
	}
	return nil
}

func newProposalUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	hx := hex.EncodeToString(b[:])
	return fmt.Sprintf("%s-%s-%s-%s-%s", hx[0:8], hx[8:12], hx[12:16], hx[16:20], hx[20:32])
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// shouldInferWorkspaceFromRecentSession returns true when a stdio MCP server was spawned globally
// (e.g. Antigravity plugin cwd == $HOME, "/", or "~/.gemini/...") rather than inside a project directory.
func (s *Server) shouldInferWorkspaceFromRecentSession(ws string) bool {
	if ws == "" || ws == "/" {
		return true
	}
	home := s.userHome
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	home = paths.RealPathClean(home)
	if home == "" {
		return false
	}
	if ws == home {
		return true
	}
	// Hidden dotfile config trees (~/.gemini, ~/.claude, ~/.codex, ~/.config, etc.)
	if strings.HasPrefix(ws, home+string(filepath.Separator)+".") {
		return true
	}
	return false
}

func (s *Server) resolveRuleSessionKey(sessID string, overrideRule *trust.Rule) string {
	if overrideRule != nil && strings.TrimSpace(overrideRule.Scope.SessionKey) != "" {
		return strings.TrimSpace(overrideRule.Scope.SessionKey)
	}
	h := strings.TrimSpace(s.harness)
	if h == "" {
		h = "agy"
	}
	cleanSess := strings.TrimSpace(sessID)
	if cleanSess != "" && cleanSess != "default" {
		return fmt.Sprintf("%s:conv:%s", h, cleanSess)
	}
	return h + ":default"
}

func (s *Server) inferRecentRequestToolCall(ctx context.Context, ws, lowerTool string) (string, string) {
	cleanWS := paths.RealPathClean(ws)
	if s.layout == nil || s.layout.DBPath == "" {
		return "", ""
	}
	st, err := store.OpenReadOnly(s.layout.DBPath)
	if err != nil {
		return "", ""
	}
	defer st.Close()

	qCtx, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
	defer cancel()
	tcs, err := st.QueryToolCalls(qCtx, store.QueryToolCallsFilter{
		Since: time.Now().UTC().Add(-5 * time.Minute).Format(time.RFC3339Nano),
		Limit: 20,
	})
	if err != nil {
		return "", ""
	}
	for _, tc := range tcs {
		if s.harness != "" && !strings.EqualFold(tc.Harness, s.harness) {
			continue
		}
		tcWS := paths.RealPathClean(tc.WorkspacePath)
		if tcWS == "" {
			tcWS = paths.RealPathClean(tc.Cwd)
		}
		if cleanWS != "" && tcWS != "" && tcWS != cleanWS {
			continue
		}
		lowName := strings.ToLower(tc.ToolName)
		matchesTool := strings.Contains(lowName, lowerTool) ||
			(lowName == "call_mcp_tool" && strings.Contains(strings.ToLower(tc.ArgsJSON), lowerTool))
		if !matchesTool {
			continue
		}
		return tc.ToolCallID, strings.TrimSpace(tc.ConversationID)
	}
	return "", ""
}

func (s *Server) inferActiveSessionForWorkspace(ctx context.Context, ws string) string {
	cleanWS := paths.RealPathClean(ws)
	if cleanWS == "" || s.layout == nil || s.layout.DBPath == "" {
		return ""
	}
	st, err := store.OpenReadOnly(s.layout.DBPath)
	if err != nil {
		return ""
	}
	defer st.Close()

	qCtx, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
	defer cancel()
	list, err := st.ListSessions(qCtx, store.ListSessionsFilter{
		Harness: s.harness,
		Limit:   12,
	})
	if err != nil {
		return ""
	}
	cutoff := time.Now().UTC().Add(-2 * time.Hour)
	for _, sm := range list {
		if paths.RealPathClean(sm.WorkspacePath) != cleanWS {
			continue
		}
		if sm.LastSeenAt != "" {
			if ts, pErr := time.Parse(time.RFC3339Nano, sm.LastSeenAt); pErr == nil && ts.Before(cutoff) {
				continue
			}
		}
		cid := strings.TrimSpace(sm.ConversationID)
		if cid != "" && cid != "default" {
			return cid
		}
	}
	return ""
}

func (s *Server) inferActiveSessionWorkspace(ctx context.Context) (string, string) {
	if s.layout == nil || s.layout.DBPath == "" {
		return "", ""
	}
	st, err := store.OpenReadOnly(s.layout.DBPath)
	if err != nil {
		return "", ""
	}
	defer st.Close()

	qCtx, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
	defer cancel()
	list, err := st.ListSessions(qCtx, store.ListSessionsFilter{
		Harness: s.harness,
		Limit:   8,
	})
	if err != nil {
		return "", ""
	}
	cutoff := time.Now().UTC().Add(-2 * time.Hour)
	for _, sm := range list {
		candWS := paths.RealPathClean(sm.WorkspacePath)
		if candWS == "" || s.shouldInferWorkspaceFromRecentSession(candWS) {
			continue
		}
		if sm.LastSeenAt != "" {
			if ts, pErr := time.Parse(time.RFC3339Nano, sm.LastSeenAt); pErr == nil && ts.Before(cutoff) {
				continue
			}
		}
		return candWS, sm.ConversationID
	}
	return "", ""
}
