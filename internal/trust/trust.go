package trust

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bgeesaman/cagey/internal/fswatch"
	"github.com/bgeesaman/cagey/internal/paths"
	yaml "github.com/bgeesaman/cagey/internal/yamlmini"
)

type GlobalMode string

const (
	GlobalModeActive   GlobalMode = "active"
	GlobalModeLockdown GlobalMode = "lockdown"
	GlobalModeBypass   GlobalMode = "bypass"
)

func ParseGlobalMode(raw string) (GlobalMode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "active":
		return GlobalModeActive, nil
	case "lockdown":
		return GlobalModeLockdown, nil
	case "bypass":
		return GlobalModeBypass, nil
	default:
		return "", fmt.Errorf("unknown global mode %q (valid: active, lockdown, bypass)", raw)
	}
}

type ProjectMode string

const (
	ProjectModeSteady   ProjectMode = "steady"
	ProjectModeLearning ProjectMode = "learning"
	ProjectModeLockdown ProjectMode = "lockdown"
	ProjectModeBypass   ProjectMode = "bypass"
)

func ParseProjectMode(raw string) (ProjectMode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "steady":
		return ProjectModeSteady, nil
	case "learning":
		return ProjectModeLearning, nil
	case "lockdown":
		return ProjectModeLockdown, nil
	case "bypass":
		return ProjectModeBypass, nil
	default:
		return "", fmt.Errorf("unknown project mode %q (valid: steady, learning, lockdown, bypass)", raw)
	}
}

const (
	MinBypassMinutes = 1
	MaxBypassMinutes = 120
)

func ClampBypassMinutes(minutes int) int {
	if minutes < MinBypassMinutes {
		return MinBypassMinutes
	}
	if minutes > MaxBypassMinutes {
		return MaxBypassMinutes
	}
	return minutes
}

func clampBypassDuration(d time.Duration) time.Duration {
	minD := time.Duration(MinBypassMinutes) * time.Minute
	maxD := time.Duration(MaxBypassMinutes) * time.Minute
	if d <= 0 {
		return 5 * time.Minute
	}
	if d < minD {
		return minD
	}
	if d > maxD {
		return maxD
	}
	return d
}

type Action string

const (
	ActionAllow       Action = "allow"
	ActionDeny        Action = "deny"
	ActionAsk         Action = "ask"
	ActionPassthrough Action = "passthrough"
)

type ScopeType string

const (
	ScopeGlobal    ScopeType = "global"
	ScopeHarness   ScopeType = "harness"
	ScopeWorkspace ScopeType = "workspace"
	ScopeSession   ScopeType = "session"
	ScopeOnce      ScopeType = "once"
)

type RuleScope struct {
	Type       ScopeType `yaml:"type" json:"type"`
	Harness    string    `yaml:"harness,omitempty" json:"harness,omitempty"`
	Workspace  string    `yaml:"workspace,omitempty" json:"workspace,omitempty"`
	SessionKey string    `yaml:"-" json:"sessionKey,omitempty"`
}

type HeaderMatcher struct {
	Present *bool   `yaml:"present,omitempty" json:"present,omitempty"`
	Exact   *string `yaml:"exact,omitempty" json:"exact,omitempty"`
	Regex   *string `yaml:"regex,omitempty" json:"regex,omitempty"`

	compiledRe *regexp.Regexp
}

type RuleMatch struct {
	Host    string                   `yaml:"host" json:"host"`
	Port    int                      `yaml:"port,omitempty" json:"port,omitempty"`
	Methods []string                 `yaml:"methods,omitempty" json:"methods,omitempty"`
	Path    string                   `yaml:"path,omitempty" json:"path,omitempty"`
	Headers map[string]HeaderMatcher `yaml:"headers,omitempty" json:"headers,omitempty"`
}

type Rule struct {
	ID               string    `yaml:"id" json:"id"`
	Action           Action    `yaml:"action" json:"action"`
	Scope            RuleScope `yaml:"scope,omitempty" json:"scope"`
	Match            RuleMatch `yaml:"match" json:"match"`
	Rationale        string    `yaml:"rationale,omitempty" json:"rationale,omitempty"`
	CreatedAt        string    `yaml:"created_at,omitempty" json:"createdAt,omitempty"`
	SourceToolCallID string    `yaml:"source_tool_call_id,omitempty" json:"sourceToolCallId,omitempty"`
	SourceSessionKey string    `yaml:"source_session_key,omitempty" json:"sourceSessionKey,omitempty"`

	compiledPathRe *regexp.Regexp
	pathIncludesQ  bool
	normWorkspace  string
	normHost       string
	normMethods    map[string]struct{}
	ephemeralSeq   uint64
	consumed       bool
}

type RulesFile struct {
	Version int    `yaml:"version" json:"version"`
	Rules   []Rule `yaml:"rules" json:"rules"`
}

type MountGrant struct {
	ID               string `yaml:"id" json:"id"`
	Path             string `yaml:"path" json:"path"`
	Mode             string `yaml:"mode" json:"mode"` // "read-only" | "read-write"
	Rationale        string `yaml:"rationale,omitempty" json:"rationale,omitempty"`
	CreatedAt        string `yaml:"created_at,omitempty" json:"createdAt,omitempty"`
	SourceToolCallID string `yaml:"source_tool_call_id,omitempty" json:"sourceToolCallId,omitempty"`
	SourceSessionKey string `yaml:"source_session_key,omitempty" json:"sourceSessionKey,omitempty"`
}

type LocalhostGrant struct {
	ID               string `yaml:"id" json:"id"`
	Mode             string `yaml:"mode" json:"mode"` // "ephemeral-test" | "ports"
	Ports            []int  `yaml:"ports,omitempty" json:"ports,omitempty"`
	Rationale        string `yaml:"rationale,omitempty" json:"rationale,omitempty"`
	CreatedAt        string `yaml:"created_at,omitempty" json:"createdAt,omitempty"`
	SourceToolCallID string `yaml:"source_tool_call_id,omitempty" json:"sourceToolCallId,omitempty"`
	SourceSessionKey string `yaml:"source_session_key,omitempty" json:"sourceSessionKey,omitempty"`
}

type SSHHostGrant struct {
	ID               string `yaml:"id" json:"id"`
	Host             string `yaml:"host" json:"host"`
	Port             int    `yaml:"port" json:"port"`
	Rationale        string `yaml:"rationale,omitempty" json:"rationale,omitempty"`
	CreatedAt        string `yaml:"created_at,omitempty" json:"createdAt,omitempty"`
	SourceToolCallID string `yaml:"source_tool_call_id,omitempty" json:"sourceToolCallId,omitempty"`
	SourceSessionKey string `yaml:"source_session_key,omitempty" json:"sourceSessionKey,omitempty"`
}

type DotenvFileGrant struct {
	ID               string `yaml:"id" json:"id"`
	RelPath          string `yaml:"rel_path" json:"relPath"`
	Mode             string `yaml:"mode" json:"mode"` // "direct-read" | "direct-read-write"
	Rationale        string `yaml:"rationale,omitempty" json:"rationale,omitempty"`
	CreatedAt        string `yaml:"created_at,omitempty" json:"createdAt,omitempty"`
	SourceToolCallID string `yaml:"source_tool_call_id,omitempty" json:"sourceToolCallId,omitempty"`
	SourceSessionKey string `yaml:"source_session_key,omitempty" json:"sourceSessionKey,omitempty"`
}

type DotenvPolicy struct {
	Mode        string            `yaml:"mode,omitempty" json:"mode"` // default "kernel-denied"
	DirectFiles []DotenvFileGrant `yaml:"direct_files,omitempty" json:"directFiles"`
}

type MCPToolGrant struct {
	ID               string `yaml:"id" json:"id"`
	Entry            string `yaml:"entry" json:"entry"` // "server:tool" or "server:*"
	Rationale        string `yaml:"rationale,omitempty" json:"rationale,omitempty"`
	CreatedAt        string `yaml:"created_at,omitempty" json:"createdAt,omitempty"`
	SourceToolCallID string `yaml:"source_tool_call_id,omitempty" json:"sourceToolCallId,omitempty"`
	SourceSessionKey string `yaml:"source_session_key,omitempty" json:"sourceSessionKey,omitempty"`
}

type CredentialBinding struct {
	ID               string   `yaml:"id" json:"id"`
	Provider         string   `yaml:"provider" json:"provider"` // gcloud | aws | gh | dotenv | command | ssh
	Profile          string   `yaml:"profile" json:"profile"`
	EnvVar           string   `yaml:"env_var,omitempty" json:"envVar,omitempty"`
	DotenvFile       string   `yaml:"dotenv_file,omitempty" json:"dotenvFile,omitempty"`
	Hosts            []string `yaml:"hosts,omitempty" json:"hosts"`
	Rationale        string   `yaml:"rationale,omitempty" json:"rationale,omitempty"`
	CreatedAt        string   `yaml:"created_at,omitempty" json:"createdAt,omitempty"`
	SourceToolCallID string   `yaml:"source_tool_call_id,omitempty" json:"sourceToolCallId,omitempty"`
	SourceSessionKey string   `yaml:"source_session_key,omitempty" json:"sourceSessionKey,omitempty"`
}

type HostCommandGrant struct {
	ID               string   `yaml:"id" json:"id"`
	ArgvPrefix       []string `yaml:"argv_prefix" json:"argvPrefix"`
	Cwd              string   `yaml:"cwd,omitempty" json:"cwd,omitempty"`
	Lifetime         string   `yaml:"lifetime" json:"lifetime"` // "once" | "workspace"
	Rationale        string   `yaml:"rationale,omitempty" json:"rationale,omitempty"`
	CreatedAt        string   `yaml:"created_at,omitempty" json:"createdAt,omitempty"`
	SourceToolCallID string   `yaml:"source_tool_call_id,omitempty" json:"sourceToolCallId,omitempty"`
	SourceSessionKey string   `yaml:"source_session_key,omitempty" json:"sourceSessionKey,omitempty"`
	Consumed         bool     `yaml:"-" json:"consumed,omitempty"`
}

// ProjectProfile represents private/projects/<slug>-<sha256_8>.yaml across all 6 trust categories.
type ProjectProfile struct {
	Version            int                 `yaml:"version" json:"version"`
	WorkspaceID        string              `yaml:"workspace_id" json:"workspaceId"`
	WorkspacePath      string              `yaml:"workspace_path" json:"workspacePath"`
	Mode               ProjectMode         `yaml:"mode,omitempty" json:"mode,omitempty"`
	EffectiveMode      ProjectMode         `yaml:"-" json:"effectiveMode,omitempty"`
	BypassExpiresAt    string              `yaml:"-" json:"bypassExpiresAt,omitempty"`
	UpdatedAt          string              `yaml:"updated_at,omitempty" json:"updatedAt,omitempty"`
	NetworkRules       []Rule              `yaml:"network_rules,omitempty" json:"networkRules"`
	FilesystemMounts   []MountGrant        `yaml:"filesystem_mounts,omitempty" json:"filesystemMounts"`
	Localhost          *LocalhostGrant     `yaml:"localhost,omitempty" json:"localhost,omitempty"`
	SSHHosts           []SSHHostGrant      `yaml:"ssh_hosts,omitempty" json:"sshHosts"`
	DotenvPolicy       DotenvPolicy        `yaml:"dotenv_policy,omitempty" json:"dotenvPolicy"`
	AllowedMCPTools    []MCPToolGrant      `yaml:"allowed_mcp_tools,omitempty" json:"allowedMcpTools"`
	CredentialBindings []CredentialBinding `yaml:"credential_bindings,omitempty" json:"credentialBindings"`
	HostCommands       []HostCommandGrant  `yaml:"host_commands,omitempty" json:"hostCommands"`
}

func (p *ProjectProfile) NormalizeSlices() {
	if p.Version <= 0 {
		p.Version = 1
	}
	if p.DotenvPolicy.Mode == "" {
		p.DotenvPolicy.Mode = "kernel-denied"
	}
	if p.NetworkRules == nil {
		p.NetworkRules = []Rule{}
	}
	if p.FilesystemMounts == nil {
		p.FilesystemMounts = []MountGrant{}
	}
	if p.SSHHosts == nil {
		p.SSHHosts = []SSHHostGrant{}
	}
	if p.DotenvPolicy.DirectFiles == nil {
		p.DotenvPolicy.DirectFiles = []DotenvFileGrant{}
	}
	if p.AllowedMCPTools == nil {
		p.AllowedMCPTools = []MCPToolGrant{}
	}
	if p.CredentialBindings == nil {
		p.CredentialBindings = []CredentialBinding{}
	}
	if p.HostCommands == nil {
		p.HostCommands = []HostCommandGrant{}
	}
}

const defaultRulesYAML = `version: 1
# Global baseline L7 rules for cagey (never auto-populated by project approvals).
# Use this file only for permanent machine-wide deny/passthrough overrides.
rules: []
`

func EnsureRulesFile(rulesPath string) error {
	if _, err := os.Stat(rulesPath); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("stat rules %s: %w", rulesPath, err)
	}
	return paths.WritePrivateFile(rulesPath, []byte(defaultRulesYAML))
}

// CrownJewelPaths returns the permanent canonical crown-jewel directories for userHome and layout.
func CrownJewelPaths(userHome string, layout *paths.Layout) []string {
	var out []string
	if userHome != "" {
		h := paths.RealPathClean(userHome)
		for _, rel := range []string{
			".ssh",
			".gnupg",
			".aws",
			".config/gcloud",
			".kube",
			"Library/Keychains",
			"Library/Application Support/Google/Chrome",
			"Library/Safari",
			"Library/Cookies",
		} {
			// Preserve unresolved subpath under canonical home even if dir doesn't exist yet.
			joined := filepath.Join(h, rel)
			if fi, err := os.Lstat(joined); err == nil && fi.Mode()&os.ModeSymlink != 0 {
				out = append(out, joined, paths.RealPathClean(joined))
			} else {
				out = append(out, joined)
			}
		}
	}
	if layout != nil && layout.PrivateDir != "" {
		out = append(out, layout.PrivateDir)
	}
	return dedupStrings(out)
}

// IsCrownJewelPath checks whether targetPath touches or sits inside any permanent crown-jewel path.
func IsCrownJewelPath(targetPath string, userHome string, layout *paths.Layout) (bool, string) {
	clean := paths.RealPathClean(targetPath)
	if clean == "" {
		return false, ""
	}
	for _, cj := range CrownJewelPaths(userHome, layout) {
		if clean == cj || strings.HasPrefix(clean, cj+string(filepath.Separator)) {
			return true, cj
		}
	}
	return false, ""
}

// IsProtectedDotenvBasename reports whether basename is a protected .env* file
// (i.e. .env or .env.*, excluding .env.example, .env.sample, .env.template).
func IsProtectedDotenvBasename(base string) bool {
	lower := strings.ToLower(strings.TrimSpace(base))
	if lower == ".env" {
		return true
	}
	if !strings.HasPrefix(lower, ".env.") {
		return false
	}
	switch lower {
	case ".env.example", ".env.sample", ".env.template":
		return false
	default:
		return true
	}
}

// IsBroadParentDirectory rejects dangerous multi-repo parent directories like /, /Users, $HOME, $HOME/code.
func IsBroadParentDirectory(targetPath, userHome string) (bool, string) {
	clean := paths.RealPathClean(targetPath)
	if clean == "" || clean == "/" || clean == "/Users" || clean == "/private" || clean == "/var" || clean == "/etc" {
		return true, "system root or top-level OS directory cannot be mounted"
	}
	if userHome != "" {
		h := paths.RealPathClean(userHome)
		if clean == h {
			return true, "user $HOME directory cannot be mounted; request a narrow cache or tool subdirectory instead"
		}
		for _, broad := range []string{"code", "projects", "repos", "src", "workspace", "workspaces", "Documents", "Desktop", "Downloads"} {
			bp := filepath.Join(h, broad)
			if clean == bp {
				return true, fmt.Sprintf("%s is a broad multi-project parent directory; request a specific subdirectory", clean)
			}
		}
	}
	return false, ""
}

func ValidateAndCompile(r *Rule, allowEphemeral bool) error {
	r.ID = strings.TrimSpace(r.ID)
	if r.ID == "" {
		return errors.New("rule id is required")
	}
	switch r.Action {
	case ActionAllow, ActionDeny, ActionAsk, ActionPassthrough:
	default:
		return fmt.Errorf("rule %q: invalid action %q", r.ID, r.Action)
	}

	if r.Scope.Type == "" {
		r.Scope.Type = ScopeGlobal
	}
	switch r.Scope.Type {
	case ScopeGlobal:
	case ScopeHarness:
		if strings.TrimSpace(r.Scope.Harness) == "" {
			return fmt.Errorf("rule %q: scope.harness is required when scope.type=harness", r.ID)
		}
	case ScopeWorkspace:
		if strings.TrimSpace(r.Scope.Workspace) == "" {
			return fmt.Errorf("rule %q: scope.workspace is required when scope.type=workspace", r.ID)
		}
		r.normWorkspace = paths.RealPathClean(r.Scope.Workspace)
		r.Scope.Workspace = r.normWorkspace
	case ScopeSession, ScopeOnce:
		if !allowEphemeral {
			return fmt.Errorf("rule %q: ephemeral scope %q cannot be persisted", r.ID, r.Scope.Type)
		}
		if strings.TrimSpace(r.Scope.Workspace) != "" {
			r.normWorkspace = paths.RealPathClean(r.Scope.Workspace)
			r.Scope.Workspace = r.normWorkspace
		}
		if strings.TrimSpace(r.Scope.SessionKey) == "" && r.normWorkspace == "" {
			return fmt.Errorf("rule %q: sessionKey or workspace is required for ephemeral scope %q", r.ID, r.Scope.Type)
		}
	default:
		return fmt.Errorf("rule %q: invalid scope.type %q", r.ID, r.Scope.Type)
	}

	host := strings.ToLower(strings.TrimSpace(r.Match.Host))
	if host == "" {
		host = "*"
	}
	if host != "*" && strings.Contains(host, "*") {
		if !strings.HasPrefix(host, "*.") || strings.Contains(host[2:], "*") || len(host) <= 2 {
			return fmt.Errorf("rule %q: wildcard host %q must be '*' or '*.domain.tld'", r.ID, r.Match.Host)
		}
	}
	r.Match.Host = host
	r.normHost = host

	if r.Match.Port < 0 || r.Match.Port > 65535 {
		return fmt.Errorf("rule %q: invalid port %d", r.ID, r.Match.Port)
	}

	if len(r.Match.Methods) > 0 {
		r.normMethods = make(map[string]struct{}, len(r.Match.Methods))
		normSlice := make([]string, 0, len(r.Match.Methods))
		for _, m := range r.Match.Methods {
			up := strings.ToUpper(strings.TrimSpace(m))
			if up == "" {
				continue
			}
			r.normMethods[up] = struct{}{}
			normSlice = append(normSlice, up)
		}
		r.Match.Methods = normSlice
	}

	p := strings.TrimSpace(r.Match.Path)
	r.Match.Path = p
	if p != "" && p != "/**" {
		re, err := compilePathGlob(p)
		if err != nil {
			return fmt.Errorf("rule %q: invalid path pattern %q: %w", r.ID, p, err)
		}
		r.compiledPathRe = re
		r.pathIncludesQ = strings.Contains(p, "?")
	}

	if len(r.Match.Headers) > 0 {
		compiledHeaders := make(map[string]HeaderMatcher, len(r.Match.Headers))
		for hk, hm := range r.Match.Headers {
			if hm.Present == nil && hm.Exact == nil && hm.Regex == nil {
				return fmt.Errorf("rule %q: header matcher %q must specify present, exact, or regex", r.ID, hk)
			}
			if hm.Regex != nil {
				re, err := regexp.Compile(*hm.Regex)
				if err != nil {
					return fmt.Errorf("rule %q: header %q invalid regex %q: %w", r.ID, hk, *hm.Regex, err)
				}
				hm.compiledRe = re
			}
			compiledHeaders[hk] = hm
		}
		r.Match.Headers = compiledHeaders
	}
	return nil
}

func compilePathGlob(pattern string) (*regexp.Regexp, error) {
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(pattern); i++ {
		if pattern[i] == '*' {
			if i+1 < len(pattern) && pattern[i+1] == '*' {
				b.WriteString(".*")
				i++
			} else {
				b.WriteString("[^/]*")
			}
		} else {
			b.WriteString(regexp.QuoteMeta(pattern[i : i+1]))
		}
	}
	b.WriteString("$")
	return regexp.Compile(b.String())
}

type Specificity struct {
	PathRank       int `json:"pathRank"`
	PathLiterals   int `json:"pathLiterals"`
	HeaderCount    int `json:"headerCount"`
	MethodRank     int `json:"methodRank"`
	HostRank       int `json:"hostRank"`
	HostSuffixLen  int `json:"hostSuffixLen"`
	PortRank       int `json:"portRank"`
	ScopeRank      int `json:"scopeRank"`
	ActionTieBreak int `json:"actionTieBreak"`
}

func (s Specificity) Compare(o Specificity) int {
	if s.PathRank != o.PathRank {
		return s.PathRank - o.PathRank
	}
	if s.PathLiterals != o.PathLiterals {
		return s.PathLiterals - o.PathLiterals
	}
	if s.HeaderCount != o.HeaderCount {
		return s.HeaderCount - o.HeaderCount
	}
	if s.MethodRank != o.MethodRank {
		return s.MethodRank - o.MethodRank
	}
	if s.HostRank != o.HostRank {
		return s.HostRank - o.HostRank
	}
	if s.HostSuffixLen != o.HostSuffixLen {
		return s.HostSuffixLen - o.HostSuffixLen
	}
	if s.PortRank != o.PortRank {
		return s.PortRank - o.PortRank
	}
	if s.ScopeRank != o.ScopeRank {
		return s.ScopeRank - o.ScopeRank
	}
	return s.ActionTieBreak - o.ActionTieBreak
}

func ComputeSpecificity(r *Rule) Specificity {
	var sp Specificity
	p := r.Match.Path
	if p == "" || p == "/**" {
		sp.PathRank = 0
	} else if !strings.Contains(p, "*") {
		sp.PathRank = 3
		sp.PathLiterals = len(p)
	} else {
		sp.PathRank = 2
		for i := 0; i < len(p); i++ {
			if p[i] != '*' {
				sp.PathLiterals++
			}
		}
	}
	sp.HeaderCount = len(r.Match.Headers)
	if len(r.normMethods) > 0 && r.Action != ActionPassthrough {
		sp.MethodRank = 1
	}
	h := r.normHost
	if h == "" || h == "*" {
		sp.HostRank = 0
	} else if strings.HasPrefix(h, "*.") {
		sp.HostRank = 2
		sp.HostSuffixLen = len(h) - 2
	} else {
		sp.HostRank = 3
		sp.HostSuffixLen = len(h)
	}
	if r.Match.Port > 0 {
		sp.PortRank = 1
	}
	switch r.Scope.Type {
	case ScopeOnce:
		sp.ScopeRank = 5
	case ScopeSession:
		sp.ScopeRank = 4
	case ScopeWorkspace:
		sp.ScopeRank = 3
	case ScopeHarness:
		sp.ScopeRank = 2
	default:
		sp.ScopeRank = 1
	}
	switch r.Action {
	case ActionDeny:
		sp.ActionTieBreak = 3
	case ActionAsk:
		sp.ActionTieBreak = 2
	default:
		sp.ActionTieBreak = 1
	}
	return sp
}

type EvalInput struct {
	Harness    string
	Workspace  string
	SessionKey string
	Host       string
	Port       int
	Method     string
	Path       string
	RawQuery   string
	Headers    http.Header
}

type EvalDecision struct {
	Action         Action      `json:"action"`
	DecisionSource string      `json:"decisionSource"`
	MatchedRuleID  string      `json:"matchedRuleId,omitempty"`
	Specificity    Specificity `json:"specificity"`
	Mode           ProjectMode `json:"mode"`
}

var ErrRuleNotFound = errors.New("rule or grant not found")

// Engine manages global baseline rules.yaml, per-project trust profiles (private/projects/*.yaml),
// ephemeral session/once grants, global posture (active/lockdown/bypass), and per-project modes.
type Engine struct {
	mu                     sync.RWMutex
	layout                 *paths.Layout
	globalRules            []Rule
	ephemeralRules         []Rule
	projects               map[string]*ProjectProfile    // workspaceID -> profile
	ephemeralHostCmds      map[string][]HostCommandGrant // workspaceID -> once host commands
	ephemeralCreds         map[string][]CredentialBinding
	ephemeralMCPTools      map[string][]MCPToolGrant
	ephemeralMounts        map[string][]MountGrant
	ephemeralLocalhost     map[string]*LocalhostGrant
	globalMode             GlobalMode
	globalBypassExpiresAt  time.Time
	defaultProjectMode     ProjectMode
	projectBypassExpiresAt map[string]time.Time // workspaceID -> expiry (in-memory only)
	projectBypassPaths     map[string]string    // workspaceID -> canonical workspacePath
	seqCounter             atomic.Uint64

	rulesWatcher    *fswatch.FileWatcher
	projectsWatcher *fswatch.FileWatcher
	onChange        func()
	onProjectChange func(workspacePath string)
}

type EngineOptions struct {
	Layout             *paths.Layout
	DefaultProjectMode ProjectMode
	OnChange           func()
	OnProjectChange    func(workspacePath string)
}

func NewEngine(opts EngineOptions) (*Engine, error) {
	if opts.Layout == nil {
		return nil, errors.New("trust.NewEngine requires Layout")
	}
	if err := opts.Layout.EnsureDirs(); err != nil {
		return nil, err
	}
	if err := EnsureRulesFile(opts.Layout.RulesPath); err != nil {
		return nil, err
	}
	defProjMode := opts.DefaultProjectMode
	switch defProjMode {
	case ProjectModeSteady, ProjectModeLearning, ProjectModeLockdown:
	default:
		defProjMode = ProjectModeSteady
	}

	e := &Engine{
		layout:                 opts.Layout,
		projects:               make(map[string]*ProjectProfile),
		ephemeralHostCmds:      make(map[string][]HostCommandGrant),
		ephemeralCreds:         make(map[string][]CredentialBinding),
		ephemeralMCPTools:      make(map[string][]MCPToolGrant),
		ephemeralMounts:        make(map[string][]MountGrant),
		ephemeralLocalhost:     make(map[string]*LocalhostGrant),
		globalMode:             GlobalModeActive,
		defaultProjectMode:     defProjMode,
		projectBypassExpiresAt: make(map[string]time.Time),
		projectBypassPaths:     make(map[string]string),
		onChange:               opts.OnChange,
		onProjectChange:        opts.OnProjectChange,
	}
	if err := e.ReloadAll(); err != nil {
		return nil, err
	}
	if rw, err := fswatch.WatchFile(opts.Layout.RulesPath, func() { _ = e.ReloadGlobalRules() }); err == nil {
		e.rulesWatcher = rw
	}
	if pw, err := fswatch.WatchDir(opts.Layout.ProjectsDir, func() { _ = e.ReloadProjects() }); err == nil {
		e.projectsWatcher = pw
	}
	return e, nil
}

func (e *Engine) Close() error {
	if e.rulesWatcher != nil {
		_ = e.rulesWatcher.Close()
	}
	if e.projectsWatcher != nil {
		_ = e.projectsWatcher.Close()
	}
	return nil
}

func (e *Engine) ReloadAll() error {
	if err := e.ReloadGlobalRules(); err != nil {
		return err
	}
	return e.ReloadProjects()
}

func (e *Engine) ReloadGlobalRules() error {
	e.mu.Lock()
	data, err := os.ReadFile(e.layout.RulesPath)
	if err != nil {
		e.mu.Unlock()
		return fmt.Errorf("read rules %s: %w", e.layout.RulesPath, err)
	}
	rules, err := ParseRulesYAML(data)
	if err != nil {
		e.mu.Unlock()
		return err
	}
	e.globalRules = rules
	e.mu.Unlock()
	e.notifyChange()
	return nil
}

func (e *Engine) ReloadProjects() error {
	e.mu.Lock()
	entries, err := os.ReadDir(e.layout.ProjectsDir)
	if err != nil {
		e.mu.Unlock()
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	loaded := make(map[string]*ProjectProfile, len(entries))
	changedWorkspaces := make([]string, 0)
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".yaml") || strings.HasPrefix(ent.Name(), ".") {
			continue
		}
		fullPath := filepath.Join(e.layout.ProjectsDir, ent.Name())
		data, err := os.ReadFile(fullPath)
		if err != nil {
			continue
		}
		prof, err := parseProjectProfileYAML(data)
		if err != nil {
			continue
		}
		if prof.WorkspaceID == "" {
			prof.WorkspaceID = strings.TrimSuffix(ent.Name(), ".yaml")
		}
		loaded[prof.WorkspaceID] = prof
		if prof.WorkspacePath != "" {
			changedWorkspaces = append(changedWorkspaces, prof.WorkspacePath)
		}
	}
	e.projects = loaded
	e.mu.Unlock()
	e.notifyChange()
	for _, ws := range changedWorkspaces {
		e.notifyProjectChange(ws)
	}
	return nil
}

func parseProjectProfileYAML(data []byte) (*ProjectProfile, error) {
	var prof ProjectProfile
	if err := yaml.Unmarshal(data, &prof); err != nil {
		return nil, fmt.Errorf("parse project profile: %w", err)
	}
	switch prof.Mode {
	case "", ProjectModeSteady, ProjectModeLearning, ProjectModeLockdown:
	default:
		// Never allow bypass or unknown modes from disk; fall back to inherited/default mode.
		prof.Mode = ""
	}
	prof.NormalizeSlices()
	for i := range prof.NetworkRules {
		r := &prof.NetworkRules[i]
		r.Scope.Type = ScopeWorkspace
		r.Scope.Workspace = prof.WorkspacePath
		if err := ValidateAndCompile(r, false); err != nil {
			return nil, err
		}
	}
	return &prof, nil
}

func ParseRulesYAML(data []byte) ([]Rule, error) {
	var rf RulesFile
	if err := yaml.Unmarshal(data, &rf); err != nil {
		return nil, fmt.Errorf("parse rules yaml: %w", err)
	}
	seenIDs := make(map[string]struct{}, len(rf.Rules))
	compiled := make([]Rule, 0, len(rf.Rules))
	for i := range rf.Rules {
		r := rf.Rules[i]
		if err := ValidateAndCompile(&r, false); err != nil {
			return nil, err
		}
		if _, dup := seenIDs[r.ID]; dup {
			return nil, fmt.Errorf("duplicate rule id %q", r.ID)
		}
		seenIDs[r.ID] = struct{}{}
		compiled = append(compiled, r)
	}
	return compiled, nil
}

func ParseSingleRuleYAML(data []byte) (Rule, error) {
	var r Rule
	if err := yaml.Unmarshal(data, &r); err != nil {
		return Rule{}, fmt.Errorf("parse rule yaml: %w", err)
	}
	if err := ValidateAndCompile(&r, false); err != nil {
		return Rule{}, err
	}
	return r, nil
}

func MarshalSingleRuleYAML(r Rule) (string, error) {
	if err := ValidateAndCompile(&r, false); err != nil {
		return "", err
	}
	b, err := yaml.Marshal(r)
	if err != nil {
		return "", fmt.Errorf("marshal rule yaml: %w", err)
	}
	return string(b), nil
}

func (e *Engine) notifyChange() {
	if e.onChange != nil {
		e.onChange()
	}
}

func (e *Engine) notifyProjectChange(workspacePath string) {
	if e.onProjectChange != nil && workspacePath != "" {
		e.onProjectChange(paths.RealPathClean(workspacePath))
	}
}

func (e *Engine) DefaultProjectMode() ProjectMode {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.defaultProjectMode
}

func (e *Engine) CurrentGlobalMode() (GlobalMode, *time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	e.expireStaleBypassesLocked(now)
	if e.globalMode == GlobalModeBypass {
		exp := e.globalBypassExpiresAt
		return e.globalMode, &exp
	}
	return e.globalMode, nil
}

func (e *Engine) expireStaleBypassesLocked(now time.Time) bool {
	changed := false
	if e.globalMode == GlobalModeBypass && !now.Before(e.globalBypassExpiresAt) {
		e.globalMode = GlobalModeActive
		e.globalBypassExpiresAt = time.Time{}
		changed = true
	}
	for wsID, exp := range e.projectBypassExpiresAt {
		if !now.Before(exp) {
			delete(e.projectBypassExpiresAt, wsID)
			delete(e.projectBypassPaths, wsID)
			changed = true
		}
	}
	return changed
}

// ExpireStaleBypasses cleans up any expired global or per-project bypass timers and returns true if any expired.
func (e *Engine) ExpireStaleBypasses() bool {
	e.mu.Lock()
	changed := e.expireStaleBypassesLocked(time.Now())
	e.mu.Unlock()
	return changed
}

func (e *Engine) SetGlobalMode(mode GlobalMode) error {
	if mode == GlobalModeBypass {
		return errors.New("global bypass mode requires SetGlobalBypass from GUI ui.sock")
	}
	switch mode {
	case GlobalModeActive, GlobalModeLockdown:
	default:
		return fmt.Errorf("invalid global mode %q (valid: active, lockdown)", mode)
	}
	e.mu.Lock()
	e.globalMode = mode
	e.globalBypassExpiresAt = time.Time{}
	e.mu.Unlock()
	e.notifyChange()
	return nil
}

func (e *Engine) SetGlobalBypass(d time.Duration) time.Time {
	d = clampBypassDuration(d)
	exp := time.Now().UTC().Add(d)
	e.mu.Lock()
	e.globalMode = GlobalModeBypass
	e.globalBypassExpiresAt = exp
	e.mu.Unlock()
	e.notifyChange()
	return exp
}

type ancestorCandidate struct {
	wsID string
	path string
}

func (e *Engine) collectAncestorsLocked(canon string) []ancestorCandidate {
	if canon == "" || canon == "/" {
		return nil
	}
	seen := make(map[string]string)
	for id, prof := range e.projects {
		if prof != nil && prof.WorkspacePath != "" && prof.WorkspacePath != canon {
			if strings.HasPrefix(canon, prof.WorkspacePath+string(filepath.Separator)) {
				seen[id] = prof.WorkspacePath
			}
		}
	}
	for id, p := range e.projectBypassPaths {
		if p != "" && p != canon {
			if strings.HasPrefix(canon, p+string(filepath.Separator)) {
				seen[id] = p
			}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]ancestorCandidate, 0, len(seen))
	for id, p := range seen {
		out = append(out, ancestorCandidate{wsID: id, path: p})
	}
	// Sort nearest parent (longest path) first.
	sort.Slice(out, func(i, j int) bool {
		return len(out[i].path) > len(out[j].path)
	})
	return out
}

func (e *Engine) resolveProjectModeLocked(workspacePath string, now time.Time) (ProjectMode, string, *time.Time) {
	e.expireStaleBypassesLocked(now)
	if strings.TrimSpace(workspacePath) == "" {
		return e.defaultProjectMode, "mode:default-" + string(e.defaultProjectMode), nil
	}
	_, wsID, canon := e.layout.ProjectFilePath(workspacePath)
	if canon == "" {
		return e.defaultProjectMode, "mode:default-" + string(e.defaultProjectMode), nil
	}

	ancestors := e.collectAncestorsLocked(canon)

	// 1. Parent Lockdown always wins over subfolders.
	for _, anc := range ancestors {
		if prof := e.projects[anc.wsID]; prof != nil && prof.Mode == ProjectModeLockdown {
			return ProjectModeLockdown, "mode:project-lockdown", nil
		}
	}

	// 2. Self explicit lockdown, active bypass, or explicit mode.
	if prof := e.projects[wsID]; prof != nil && prof.Mode == ProjectModeLockdown {
		return ProjectModeLockdown, "mode:project-lockdown", nil
	}
	if exp, ok := e.projectBypassExpiresAt[wsID]; ok {
		cpExp := exp
		return ProjectModeBypass, "mode:project-bypass", &cpExp
	}
	if prof := e.projects[wsID]; prof != nil && prof.Mode != "" {
		return prof.Mode, "mode:project-" + string(prof.Mode), nil
	}

	// 3. Inherit nearest parent folder's active bypass or explicit mode when unset.
	for _, anc := range ancestors {
		if exp, ok := e.projectBypassExpiresAt[anc.wsID]; ok {
			cpExp := exp
			return ProjectModeBypass, "mode:project-bypass", &cpExp
		}
		if prof := e.projects[anc.wsID]; prof != nil && prof.Mode != "" {
			return prof.Mode, "mode:project-" + string(prof.Mode), nil
		}
	}

	// 4. Fallback to default project mode.
	return e.defaultProjectMode, "mode:default-" + string(e.defaultProjectMode), nil
}

func (e *Engine) effectiveEvalModeLocked(workspacePath string, now time.Time) (ProjectMode, string, *time.Time) {
	e.expireStaleBypassesLocked(now)
	if e.globalMode == GlobalModeLockdown {
		return ProjectModeLockdown, "mode:global-lockdown", nil
	}
	if e.globalMode == GlobalModeBypass {
		exp := e.globalBypassExpiresAt
		return ProjectModeBypass, "mode:global-bypass", &exp
	}
	return e.resolveProjectModeLocked(workspacePath, now)
}

// EffectiveMode resolves the full Global x Project operating mode for workspacePath.
func (e *Engine) EffectiveMode(workspacePath string) (ProjectMode, string, *time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.effectiveEvalModeLocked(workspacePath, time.Now())
}

// IsLockedDown returns true (with decisionSource) if either Global or workspacePath (or an ancestor) is in lockdown.
func (e *Engine) IsLockedDown(workspacePath string) (bool, string) {
	mode, src, _ := e.EffectiveMode(workspacePath)
	if mode == ProjectModeLockdown {
		return true, src
	}
	return false, ""
}

// ProjectModeStatus returns the workspace's persisted mode ("" if inheriting/default), its resolved project mode, and any project bypass expiry.
func (e *Engine) ProjectModeStatus(workspacePath string) (configured ProjectMode, effective ProjectMode, bypassExpiresAt *time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	if strings.TrimSpace(workspacePath) != "" {
		_, wsID, _ := e.layout.ProjectFilePath(workspacePath)
		if prof := e.projects[wsID]; prof != nil {
			configured = prof.Mode
		}
	}
	effective, _, bypassExpiresAt = e.resolveProjectModeLocked(workspacePath, now)
	return configured, effective, bypassExpiresAt
}

// SetProjectMode persists steady, learning, or lockdown for workspacePath (clearing any active project bypass).
func (e *Engine) SetProjectMode(workspacePath string, mode ProjectMode) (ProjectProfile, error) {
	if strings.TrimSpace(workspacePath) == "" {
		return ProjectProfile{}, errors.New("workspacePath is required")
	}
	if mode == ProjectModeBypass {
		return ProjectProfile{}, errors.New("project bypass mode requires SetProjectBypass from GUI ui.sock")
	}
	switch mode {
	case ProjectModeSteady, ProjectModeLearning, ProjectModeLockdown:
	default:
		return ProjectProfile{}, fmt.Errorf("invalid project mode %q (valid: steady, learning, lockdown)", mode)
	}

	e.mu.Lock()
	prof, filePath, canon := e.getOrCreateProjectLocked(workspacePath)
	if mode != ProjectModeLockdown {
		for _, anc := range e.collectAncestorsLocked(canon) {
			if ancProf := e.projects[anc.wsID]; ancProf != nil && ancProf.Mode == ProjectModeLockdown {
				e.mu.Unlock()
				return ProjectProfile{}, fmt.Errorf("parent workspace %s is in lockdown; unlock parent workspace first", anc.path)
			}
		}
	}
	delete(e.projectBypassExpiresAt, prof.WorkspaceID)
	delete(e.projectBypassPaths, prof.WorkspaceID)
	prof.Mode = mode
	if err := e.saveProjectLocked(prof, filePath); err != nil {
		e.mu.Unlock()
		return ProjectProfile{}, err
	}
	e.mu.Unlock()

	e.notifyChange()
	e.notifyProjectChange(canon)
	return e.GetProjectProfile(canon), nil
}

// SetProjectBypass enables temporary in-memory network/SSH bypass for workspacePath (clamped 1..120m).
func (e *Engine) SetProjectBypass(workspacePath string, d time.Duration) (time.Time, error) {
	if strings.TrimSpace(workspacePath) == "" {
		return time.Time{}, errors.New("workspacePath is required")
	}
	_, wsID, canon := e.layout.ProjectFilePath(workspacePath)
	d = clampBypassDuration(d)
	exp := time.Now().UTC().Add(d)

	e.mu.Lock()
	for _, anc := range e.collectAncestorsLocked(canon) {
		if ancProf := e.projects[anc.wsID]; ancProf != nil && ancProf.Mode == ProjectModeLockdown {
			e.mu.Unlock()
			return time.Time{}, fmt.Errorf("parent workspace %s is in lockdown; unlock parent workspace first", anc.path)
		}
	}
	// If this project itself was persisted in lockdown, step its persisted mode back to steady so when bypass expires it doesn't silently snap back into lockdown unexpectedly—or keep persisted mode? Wait: reverting to steady if unset, or if it was lockdown clear lockdown? No: if a repo was in steady or learning, keep steady/learning; if it was in lockdown, clearing lockdown to steady or keeping lockdown? Wait: user expects bypass to expire back to steady/learning (or whatever mode it had); if they explicitly bypassed a locked-down repo, reverting back to lockdown after 5m is actually safe and predictable!
	e.projectBypassExpiresAt[wsID] = exp
	e.projectBypassPaths[wsID] = canon
	e.mu.Unlock()

	e.notifyChange()
	return exp, nil
}

// ClearProjectBypass ends an active temporary bypass on workspacePath immediately.
func (e *Engine) ClearProjectBypass(workspacePath string) {
	if strings.TrimSpace(workspacePath) == "" {
		return
	}
	_, wsID, _ := e.layout.ProjectFilePath(workspacePath)
	e.mu.Lock()
	delete(e.projectBypassExpiresAt, wsID)
	delete(e.projectBypassPaths, wsID)
	e.mu.Unlock()
	e.notifyChange()
}

// GetProjectProfile returns a deep copy of the project profile for workspacePath
// (inheriting grants from any ancestor workspace profile when running inside a subdirectory,
// plus any active `once` host commands).
func (e *Engine) GetProjectProfile(workspacePath string) ProjectProfile {
	_, wsID, canon := e.layout.ProjectFilePath(workspacePath)
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()

	var out ProjectProfile
	if existing, ok := e.projects[wsID]; ok && existing != nil {
		out = cloneProjectProfile(existing)
	} else {
		out = ProjectProfile{
			Version:       1,
			WorkspaceID:   wsID,
			WorkspacePath: canon,
		}
		out.NormalizeSlices()
	}

	effMode, _, exp := e.resolveProjectModeLocked(canon, now)
	out.EffectiveMode = effMode
	if exp != nil {
		out.BypassExpiresAt = exp.UTC().Format(time.RFC3339Nano)
	} else {
		out.BypassExpiresAt = ""
	}

	// Merge grants from any ancestor workspace profile (e.g. parent ~/code/acme when cwd is ~/code/acme/service)
	if canon != "" && canon != "/" {
		for otherID, anc := range e.projects {
			if otherID == wsID || anc == nil || anc.WorkspacePath == "" {
				continue
			}
			if strings.HasPrefix(canon, anc.WorkspacePath+string(filepath.Separator)) {
				mergeAncestorProjectGrants(&out, anc)
				e.mergeEphemeralProjectGrantsLocked(&out, otherID)
			}
		}
		// Also check ancestor workspaces that only have in-memory ephemeral session grants
		for otherID := range e.ephemeralCreds {
			if otherID == wsID {
				continue
			}
			// Already merged if otherID was in e.projects
			if _, inProj := e.projects[otherID]; !inProj {
				e.mergeEphemeralProjectGrantsLocked(&out, otherID)
			}
		}
	}

	e.mergeEphemeralProjectGrantsLocked(&out, wsID)
	return out
}

func (e *Engine) mergeEphemeralProjectGrantsLocked(dst *ProjectProfile, wsID string) {
	if mounts := e.ephemeralMounts[wsID]; len(mounts) > 0 {
		dst.FilesystemMounts = append(dst.FilesystemMounts, mounts...)
	}
	if dst.Localhost == nil {
		if lh := e.ephemeralLocalhost[wsID]; lh != nil {
			cp := *lh
			cp.Ports = append([]int(nil), lh.Ports...)
			dst.Localhost = &cp
		}
	}
	if mcps := e.ephemeralMCPTools[wsID]; len(mcps) > 0 {
		dst.AllowedMCPTools = append(dst.AllowedMCPTools, mcps...)
	}
	if creds := e.ephemeralCreds[wsID]; len(creds) > 0 {
		mergeCredentialBindingsInto(&dst.CredentialBindings, creds)
	}
	for _, cmd := range e.ephemeralHostCmds[wsID] {
		if !cmd.Consumed {
			dst.HostCommands = append(dst.HostCommands, cmd)
		}
	}
}

func mergeAncestorProjectGrants(dst *ProjectProfile, anc *ProjectProfile) {
	cp := cloneProjectProfile(anc)
	dst.NetworkRules = append(dst.NetworkRules, cp.NetworkRules...)
	dst.FilesystemMounts = append(dst.FilesystemMounts, cp.FilesystemMounts...)
	if dst.Localhost == nil && cp.Localhost != nil {
		dst.Localhost = cp.Localhost
	}
	dst.SSHHosts = append(dst.SSHHosts, cp.SSHHosts...)
	dst.AllowedMCPTools = append(dst.AllowedMCPTools, cp.AllowedMCPTools...)
	mergeCredentialBindingsInto(&dst.CredentialBindings, cp.CredentialBindings)
	dst.HostCommands = append(dst.HostCommands, cp.HostCommands...)
}

func unionNormalizedHosts(existing, incoming []string) []string {
	out := make([]string, 0, len(existing)+len(incoming))
	seen := make(map[string]bool, len(existing)+len(incoming))
	for _, list := range [][]string{existing, incoming} {
		for _, h := range list {
			nh := strings.ToLower(strings.TrimSpace(h))
			if nh == "" || seen[nh] {
				continue
			}
			seen[nh] = true
			out = append(out, nh)
		}
	}
	return out
}

func mergeCredentialBindingsInto(dst *[]CredentialBinding, src []CredentialBinding) {
	for _, cb := range src {
		matched := false
		for i := range *dst {
			ex := &(*dst)[i]
			if ex.Provider == cb.Provider && ex.Profile == cb.Profile && ex.EnvVar == cb.EnvVar {
				ex.Hosts = unionNormalizedHosts(ex.Hosts, cb.Hosts)
				matched = true
				break
			}
		}
		if !matched {
			cp := cb
			cp.Hosts = unionNormalizedHosts(nil, cb.Hosts)
			*dst = append(*dst, cp)
		}
	}
}

func cloneProjectProfile(p *ProjectProfile) ProjectProfile {
	cp := *p
	cp.NetworkRules = append([]Rule(nil), p.NetworkRules...)
	cp.FilesystemMounts = append([]MountGrant(nil), p.FilesystemMounts...)
	if p.Localhost != nil {
		lh := *p.Localhost
		lh.Ports = append([]int(nil), p.Localhost.Ports...)
		cp.Localhost = &lh
	}
	cp.SSHHosts = append([]SSHHostGrant(nil), p.SSHHosts...)
	cp.DotenvPolicy.DirectFiles = append([]DotenvFileGrant(nil), p.DotenvPolicy.DirectFiles...)
	cp.AllowedMCPTools = append([]MCPToolGrant(nil), p.AllowedMCPTools...)
	cp.CredentialBindings = make([]CredentialBinding, len(p.CredentialBindings))
	for i, b := range p.CredentialBindings {
		b.Hosts = append([]string(nil), b.Hosts...)
		cp.CredentialBindings[i] = b
	}
	cp.HostCommands = make([]HostCommandGrant, len(p.HostCommands))
	for i, hc := range p.HostCommands {
		hc.ArgvPrefix = append([]string(nil), hc.ArgvPrefix...)
		cp.HostCommands[i] = hc
	}
	cp.NormalizeSlices()
	return cp
}

func (e *Engine) ListProjects() []ProjectProfile {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	e.expireStaleBypassesLocked(now)

	seen := make(map[string]bool, len(e.projects)+len(e.projectBypassPaths))
	out := make([]ProjectProfile, 0, len(e.projects)+len(e.projectBypassPaths))
	for wsID, p := range e.projects {
		seen[wsID] = true
		cp := cloneProjectProfile(p)
		for _, hc := range e.ephemeralHostCmds[wsID] {
			if !hc.Consumed {
				cp.HostCommands = append(cp.HostCommands, hc)
			}
		}
		effMode, _, exp := e.resolveProjectModeLocked(cp.WorkspacePath, now)
		cp.EffectiveMode = effMode
		if exp != nil {
			cp.BypassExpiresAt = exp.UTC().Format(time.RFC3339Nano)
		}
		out = append(out, cp)
	}
	for wsID, canon := range e.projectBypassPaths {
		if seen[wsID] || canon == "" {
			continue
		}
		cp := ProjectProfile{
			Version:       1,
			WorkspaceID:   wsID,
			WorkspacePath: canon,
		}
		cp.NormalizeSlices()
		effMode, _, exp := e.resolveProjectModeLocked(canon, now)
		cp.EffectiveMode = effMode
		if exp != nil {
			cp.BypassExpiresAt = exp.UTC().Format(time.RFC3339Nano)
		}
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].WorkspacePath < out[j].WorkspacePath
	})
	return out
}

func (e *Engine) getOrCreateProjectLocked(workspacePath string) (*ProjectProfile, string, string) {
	filePath, wsID, canon := e.layout.ProjectFilePath(workspacePath)
	prof, ok := e.projects[wsID]
	if !ok || prof == nil {
		prof = &ProjectProfile{
			Version:       1,
			WorkspaceID:   wsID,
			WorkspacePath: canon,
		}
		prof.NormalizeSlices()
		e.projects[wsID] = prof
	}
	return prof, filePath, canon
}

func (e *Engine) saveProjectLocked(prof *ProjectProfile, filePath string) error {
	prof.Version = 1
	prof.UpdatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	raw, err := yaml.Marshal(prof)
	if err != nil {
		return fmt.Errorf("marshal project profile: %w", err)
	}
	return paths.WritePrivateFile(filePath, raw)
}

func (e *Engine) nextID(prefix string) string {
	seq := e.seqCounter.Add(1)
	return fmt.Sprintf("%s-%d-%d", prefix, time.Now().UTC().Unix(), seq)
}

// AddProjectNetworkRule saves a workspace-scoped L7 rule into projects/<workspace-id>.yaml.
func (e *Engine) AddProjectNetworkRule(workspacePath string, r Rule) (Rule, error) {
	if strings.TrimSpace(workspacePath) == "" {
		return Rule{}, errors.New("workspacePath is required for project network rule")
	}
	if r.ID == "" {
		r.ID = e.nextID("net")
	}
	if r.Action == "" {
		r.Action = ActionAllow
	}
	if r.CreatedAt == "" {
		r.CreatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	}
	_, _, canon := e.layout.ProjectFilePath(workspacePath)
	r.Scope = RuleScope{
		Type:      ScopeWorkspace,
		Workspace: canon,
	}
	if err := ValidateAndCompile(&r, false); err != nil {
		return Rule{}, err
	}

	e.mu.Lock()
	prof, filePath, _ := e.getOrCreateProjectLocked(canon)
	replaced := false
	for i := range prof.NetworkRules {
		if prof.NetworkRules[i].ID == r.ID {
			prof.NetworkRules[i] = r
			replaced = true
			break
		}
	}
	if !replaced {
		prof.NetworkRules = append(prof.NetworkRules, r)
	}
	if err := e.saveProjectLocked(prof, filePath); err != nil {
		e.mu.Unlock()
		return Rule{}, err
	}
	e.mu.Unlock()
	e.notifyChange()
	e.notifyProjectChange(canon)
	return r, nil
}

// AddProjectMount adds or updates a .sb filesystem mount grant for workspacePath.
func (e *Engine) AddProjectMount(workspacePath, mountPath, mode, rationale string) (MountGrant, error) {
	if strings.TrimSpace(workspacePath) == "" {
		return MountGrant{}, errors.New("workspacePath is required")
	}
	cleanMount := paths.RealPathClean(mountPath)
	if cleanMount == "" {
		return MountGrant{}, errors.New("mount path is required")
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode != "read-only" && mode != "read-write" {
		return MountGrant{}, fmt.Errorf("invalid mount mode %q (expected read-only or read-write)", mode)
	}
	home, _ := os.UserHomeDir()
	if isCJ, cj := IsCrownJewelPath(cleanMount, home, e.layout); isCJ {
		return MountGrant{}, fmt.Errorf("crown-jewel path %s is permanently kernel-denied", cj)
	}
	if isBroad, reason := IsBroadParentDirectory(cleanMount, home); isBroad {
		return MountGrant{}, errors.New(reason)
	}

	e.mu.Lock()
	prof, filePath, canon := e.getOrCreateProjectLocked(workspacePath)
	grant := MountGrant{
		ID:        e.nextID("mnt"),
		Path:      cleanMount,
		Mode:      mode,
		Rationale: strings.TrimSpace(rationale),
		CreatedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
	replaced := false
	for i := range prof.FilesystemMounts {
		if prof.FilesystemMounts[i].Path == cleanMount {
			grant.ID = prof.FilesystemMounts[i].ID
			prof.FilesystemMounts[i] = grant
			replaced = true
			break
		}
	}
	if !replaced {
		prof.FilesystemMounts = append(prof.FilesystemMounts, grant)
	}
	if err := e.saveProjectLocked(prof, filePath); err != nil {
		e.mu.Unlock()
		return MountGrant{}, err
	}
	e.mu.Unlock()
	e.notifyChange()
	e.notifyProjectChange(canon)
	return grant, nil
}

// SetProjectLocalhost sets the localhost loopback grant for workspacePath.
func (e *Engine) SetProjectLocalhost(workspacePath, mode string, ports []int, rationale string) (LocalhostGrant, error) {
	if strings.TrimSpace(workspacePath) == "" {
		return LocalhostGrant{}, errors.New("workspacePath is required")
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode != "ephemeral-test" && mode != "ports" {
		return LocalhostGrant{}, fmt.Errorf("invalid localhost mode %q (expected ephemeral-test or ports)", mode)
	}
	var cleanPorts []int
	if mode == "ports" {
		if len(ports) == 0 {
			return LocalhostGrant{}, errors.New("ports mode requires at least one port")
		}
		for _, p := range ports {
			if p <= 0 || p > 65535 {
				return LocalhostGrant{}, fmt.Errorf("invalid port %d", p)
			}
			if p == 9222 || p == 2375 {
				return LocalhostGrant{}, fmt.Errorf("sensitive host control port %d cannot be granted", p)
			}
			cleanPorts = append(cleanPorts, p)
		}
		sort.Ints(cleanPorts)
	}

	e.mu.Lock()
	prof, filePath, canon := e.getOrCreateProjectLocked(workspacePath)
	id := e.nextID("lh")
	if prof.Localhost != nil && prof.Localhost.ID != "" {
		id = prof.Localhost.ID
	}
	grant := LocalhostGrant{
		ID:        id,
		Mode:      mode,
		Ports:     cleanPorts,
		Rationale: strings.TrimSpace(rationale),
		CreatedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
	prof.Localhost = &grant
	if err := e.saveProjectLocked(prof, filePath); err != nil {
		e.mu.Unlock()
		return LocalhostGrant{}, err
	}
	e.mu.Unlock()
	e.notifyChange()
	e.notifyProjectChange(canon)
	return grant, nil
}

// AddProjectDotenvDirect adds a direct-read or direct-read-write override for a workspace .env* file.
func (e *Engine) AddProjectDotenvDirect(workspacePath, relOrAbsPath, mode, rationale string) (DotenvFileGrant, error) {
	if strings.TrimSpace(workspacePath) == "" {
		return DotenvFileGrant{}, errors.New("workspacePath is required")
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	switch mode {
	case "dotenv-direct-read":
		mode = "direct-read"
	case "dotenv-direct-read-write":
		mode = "direct-read-write"
	}
	if mode != "direct-read" && mode != "direct-read-write" {
		return DotenvFileGrant{}, fmt.Errorf("invalid dotenv mode %q (expected direct-read or direct-read-write)", mode)
	}
	_, _, canonWS := e.layout.ProjectFilePath(workspacePath)
	rel := strings.TrimSpace(relOrAbsPath)
	if rel == "" {
		rel = ".env"
	}
	if filepath.IsAbs(rel) {
		cleanTarget := paths.RealPathClean(rel)
		r, err := filepath.Rel(canonWS, cleanTarget)
		if err != nil || strings.HasPrefix(r, "..") {
			return DotenvFileGrant{}, fmt.Errorf("dotenv file %q must reside inside workspace %s", rel, canonWS)
		}
		rel = r
	}
	rel = filepath.Clean(rel)
	if strings.HasPrefix(rel, "..") {
		return DotenvFileGrant{}, fmt.Errorf("invalid relative dotenv path %q", rel)
	}

	e.mu.Lock()
	prof, filePath, _ := e.getOrCreateProjectLocked(canonWS)
	grant := DotenvFileGrant{
		ID:        e.nextID("env"),
		RelPath:   rel,
		Mode:      mode,
		Rationale: strings.TrimSpace(rationale),
		CreatedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
	replaced := false
	for i := range prof.DotenvPolicy.DirectFiles {
		if prof.DotenvPolicy.DirectFiles[i].RelPath == rel {
			grant.ID = prof.DotenvPolicy.DirectFiles[i].ID
			prof.DotenvPolicy.DirectFiles[i] = grant
			replaced = true
			break
		}
	}
	if !replaced {
		prof.DotenvPolicy.DirectFiles = append(prof.DotenvPolicy.DirectFiles, grant)
	}
	if err := e.saveProjectLocked(prof, filePath); err != nil {
		e.mu.Unlock()
		return DotenvFileGrant{}, err
	}
	e.mu.Unlock()
	e.notifyChange()
	e.notifyProjectChange(canonWS)
	return grant, nil
}

// AddProjectSSHHost allowlists an SSH destination host:port for `cagey ssh-proxy` CONNECT tunnels.
func (e *Engine) AddProjectSSHHost(workspacePath, host string, port int, rationale string) (SSHHostGrant, error) {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" || strings.Contains(host, "*") {
		return SSHHostGrant{}, fmt.Errorf("ssh host %q must be an exact hostname", host)
	}
	if port <= 0 {
		port = 22
	}
	e.mu.Lock()
	prof, filePath, canon := e.getOrCreateProjectLocked(workspacePath)
	grant := SSHHostGrant{
		ID:        e.nextID("ssh"),
		Host:      host,
		Port:      port,
		Rationale: strings.TrimSpace(rationale),
		CreatedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
	replaced := false
	for i := range prof.SSHHosts {
		if prof.SSHHosts[i].Host == host && prof.SSHHosts[i].Port == port {
			grant.ID = prof.SSHHosts[i].ID
			prof.SSHHosts[i] = grant
			replaced = true
			break
		}
	}
	if !replaced {
		prof.SSHHosts = append(prof.SSHHosts, grant)
	}
	if err := e.saveProjectLocked(prof, filePath); err != nil {
		e.mu.Unlock()
		return SSHHostGrant{}, err
	}
	e.mu.Unlock()
	e.notifyChange()
	e.notifyProjectChange(canon)
	return grant, nil
}

func (e *Engine) HasProjectSSHHost(workspacePath, host string, port int) bool {
	if port <= 0 {
		port = 22
	}
	host = strings.ToLower(strings.TrimSpace(host))
	prof := e.GetProjectProfile(workspacePath)
	for _, g := range prof.SSHHosts {
		if g.Host == host && g.Port == port {
			return true
		}
	}
	for _, b := range prof.CredentialBindings {
		if b.Provider == "ssh" {
			for _, h := range b.Hosts {
				if MatchHostGlob(h, host) {
					return true
				}
			}
		}
	}
	return false
}

// AddProjectMCPTool allowlists a 3rd-party MCP tool ("server:tool" or "server:*") for workspacePath.
func (e *Engine) AddProjectMCPTool(workspacePath, entry, rationale string) (MCPToolGrant, error) {
	entry = strings.TrimSpace(entry)
	if !strings.Contains(entry, ":") {
		return MCPToolGrant{}, fmt.Errorf("invalid MCP entry %q (expected server:tool)", entry)
	}
	e.mu.Lock()
	prof, filePath, canon := e.getOrCreateProjectLocked(workspacePath)
	grant := MCPToolGrant{
		ID:        e.nextID("mcp"),
		Entry:     entry,
		Rationale: strings.TrimSpace(rationale),
		CreatedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
	for i := range prof.AllowedMCPTools {
		if strings.EqualFold(prof.AllowedMCPTools[i].Entry, entry) {
			e.mu.Unlock()
			return prof.AllowedMCPTools[i], nil
		}
	}
	prof.AllowedMCPTools = append(prof.AllowedMCPTools, grant)
	if err := e.saveProjectLocked(prof, filePath); err != nil {
		e.mu.Unlock()
		return MCPToolGrant{}, err
	}
	e.mu.Unlock()
	e.notifyChange()
	e.notifyProjectChange(canon)
	return grant, nil
}

func (e *Engine) IsProjectMCPToolAllowed(workspacePath, server, tool string) bool {
	if strings.EqualFold(server, "cagey") || strings.EqualFold(server, "cagey_cagey") {
		return true
	}
	prof := e.GetProjectProfile(workspacePath)
	exact := strings.ToLower(server + ":" + tool)
	wild := strings.ToLower(server + ":*")
	for _, g := range prof.AllowedMCPTools {
		low := strings.ToLower(g.Entry)
		if low == exact || low == wild {
			return true
		}
	}
	return false
}

func (e *Engine) normalizeCredentialBinding(b CredentialBinding) (CredentialBinding, error) {
	b.Provider = strings.ToLower(strings.TrimSpace(b.Provider))
	switch b.Provider {
	case "gcloud", "aws", "gh", "dotenv", "command", "ssh":
	default:
		return CredentialBinding{}, fmt.Errorf("invalid credential provider %q", b.Provider)
	}
	b.Profile = strings.TrimSpace(b.Profile)
	if b.Profile == "" {
		b.Profile = "default"
	}
	if b.Provider != "ssh" && len(b.Hosts) == 0 {
		return CredentialBinding{}, errors.New("credential binding requires at least one pinned host")
	}
	for _, h := range b.Hosts {
		nh := strings.ToLower(strings.TrimSpace(h))
		if nh == "" || nh == "*" {
			return CredentialBinding{}, fmt.Errorf("wildcard '*' host is forbidden in credential binding")
		}
	}
	b.Hosts = unionNormalizedHosts(nil, b.Hosts)
	if b.ID == "" {
		b.ID = e.nextID("cred")
	}
	if b.CreatedAt == "" {
		b.CreatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	}
	return b, nil
}

// AddProjectCredentialBinding binds a named host credential provider/profile and pinned hosts to workspacePath,
// additively unioning new hosts onto any existing (provider, profile, envVar) binding instead of overwriting.
func (e *Engine) AddProjectCredentialBinding(workspacePath string, b CredentialBinding) (CredentialBinding, error) {
	var err error
	b, err = e.normalizeCredentialBinding(b)
	if err != nil {
		return CredentialBinding{}, err
	}

	e.mu.Lock()
	prof, filePath, canon := e.getOrCreateProjectLocked(workspacePath)
	merged := false
	for i := range prof.CredentialBindings {
		ex := &prof.CredentialBindings[i]
		if ex.Provider == b.Provider && ex.Profile == b.Profile && ex.EnvVar == b.EnvVar {
			ex.Hosts = unionNormalizedHosts(ex.Hosts, b.Hosts)
			if strings.TrimSpace(b.DotenvFile) != "" {
				ex.DotenvFile = strings.TrimSpace(b.DotenvFile)
			}
			if strings.TrimSpace(b.Rationale) != "" {
				ex.Rationale = strings.TrimSpace(b.Rationale)
			}
			if strings.TrimSpace(b.SourceToolCallID) != "" {
				ex.SourceToolCallID = strings.TrimSpace(b.SourceToolCallID)
			}
			if strings.TrimSpace(b.SourceSessionKey) != "" {
				ex.SourceSessionKey = strings.TrimSpace(b.SourceSessionKey)
			}
			b = *ex
			b.Hosts = append([]string(nil), ex.Hosts...)
			merged = true
			break
		}
	}
	if !merged {
		prof.CredentialBindings = append(prof.CredentialBindings, b)
	}
	if err := e.saveProjectLocked(prof, filePath); err != nil {
		e.mu.Unlock()
		return CredentialBinding{}, err
	}
	e.mu.Unlock()
	e.notifyChange()
	e.notifyProjectChange(canon)
	return b, nil
}

// AddEphemeralCredentialBinding binds a synthetic credential in daemon memory for the active session
// without writing to projects/<workspace-id>.yaml, additively unioning hosts on repeat session grants.
func (e *Engine) AddEphemeralCredentialBinding(workspacePath string, b CredentialBinding) (CredentialBinding, error) {
	var err error
	b, err = e.normalizeCredentialBinding(b)
	if err != nil {
		return CredentialBinding{}, err
	}
	_, wsID, canon := e.layout.ProjectFilePath(workspacePath)

	e.mu.Lock()
	list := e.ephemeralCreds[wsID]
	merged := false
	for i := range list {
		ex := &list[i]
		if ex.Provider == b.Provider && ex.Profile == b.Profile && ex.EnvVar == b.EnvVar {
			ex.Hosts = unionNormalizedHosts(ex.Hosts, b.Hosts)
			if strings.TrimSpace(b.DotenvFile) != "" {
				ex.DotenvFile = strings.TrimSpace(b.DotenvFile)
			}
			if strings.TrimSpace(b.Rationale) != "" {
				ex.Rationale = strings.TrimSpace(b.Rationale)
			}
			if strings.TrimSpace(b.SourceToolCallID) != "" {
				ex.SourceToolCallID = strings.TrimSpace(b.SourceToolCallID)
			}
			if strings.TrimSpace(b.SourceSessionKey) != "" {
				ex.SourceSessionKey = strings.TrimSpace(b.SourceSessionKey)
			}
			b = *ex
			b.Hosts = append([]string(nil), ex.Hosts...)
			merged = true
			break
		}
	}
	if !merged {
		list = append(list, b)
	}
	e.ephemeralCreds[wsID] = list
	e.mu.Unlock()
	e.notifyChange()
	e.notifyProjectChange(canon)
	return b, nil
}

// AddEphemeralMCPTool grants a 3rd-party MCP tool in daemon memory for the active session without writing to disk.
func (e *Engine) AddEphemeralMCPTool(workspacePath, entry, rationale string) (MCPToolGrant, error) {
	entry = strings.TrimSpace(entry)
	if entry == "" || !strings.Contains(entry, ":") {
		return MCPToolGrant{}, fmt.Errorf("invalid MCP tool entry %q (expected server:tool)", entry)
	}
	_, wsID, canon := e.layout.ProjectFilePath(workspacePath)
	grant := MCPToolGrant{
		ID:        e.nextID("mcp-eph"),
		Entry:     entry,
		Rationale: strings.TrimSpace(rationale),
		CreatedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
	e.mu.Lock()
	for _, ex := range e.ephemeralMCPTools[wsID] {
		if strings.EqualFold(ex.Entry, entry) {
			e.mu.Unlock()
			return ex, nil
		}
	}
	e.ephemeralMCPTools[wsID] = append(e.ephemeralMCPTools[wsID], grant)
	e.mu.Unlock()
	e.notifyChange()
	e.notifyProjectChange(canon)
	return grant, nil
}

// AddEphemeralMount grants an in-memory Seatbelt mount for the active daemon session without writing to disk.
func (e *Engine) AddEphemeralMount(workspacePath, targetPath, mode, rationale string) (MountGrant, error) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode != "read-only" && mode != "read-write" {
		return MountGrant{}, fmt.Errorf("invalid mount mode %q", mode)
	}
	cleanTarget := paths.RealPathClean(targetPath)
	if cleanTarget == "" {
		return MountGrant{}, errors.New("mount path is required")
	}
	userHome, _ := os.UserHomeDir()
	if isCJ, cj := IsCrownJewelPath(cleanTarget, userHome, e.layout); isCJ {
		return MountGrant{}, fmt.Errorf("crown-jewel path %s cannot be mounted", cj)
	}
	if isBroad, why := IsBroadParentDirectory(cleanTarget, userHome); isBroad {
		return MountGrant{}, errors.New(why)
	}
	_, wsID, canon := e.layout.ProjectFilePath(workspacePath)
	grant := MountGrant{
		ID:        e.nextID("mnt-eph"),
		Path:      cleanTarget,
		Mode:      mode,
		Rationale: strings.TrimSpace(rationale),
		CreatedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
	e.mu.Lock()
	e.ephemeralMounts[wsID] = append(e.ephemeralMounts[wsID], grant)
	e.mu.Unlock()
	e.notifyChange()
	e.notifyProjectChange(canon)
	return grant, nil
}

// SetEphemeralLocalhost grants in-memory localhost loopback access for the active daemon session without writing to disk.
func (e *Engine) SetEphemeralLocalhost(workspacePath, mode string, ports []int, rationale string) (LocalhostGrant, error) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode != "ephemeral-test" && mode != "ports" {
		return LocalhostGrant{}, fmt.Errorf("invalid localhost mode %q", mode)
	}
	if mode == "ports" && len(ports) == 0 {
		return LocalhostGrant{}, errors.New("ports mode requires at least one port")
	}
	_, wsID, canon := e.layout.ProjectFilePath(workspacePath)
	grant := LocalhostGrant{
		ID:        e.nextID("lh-eph"),
		Mode:      mode,
		Ports:     append([]int(nil), ports...),
		Rationale: strings.TrimSpace(rationale),
		CreatedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}
	e.mu.Lock()
	e.ephemeralLocalhost[wsID] = &grant
	e.mu.Unlock()
	e.notifyChange()
	e.notifyProjectChange(canon)
	return grant, nil
}

// AddHostCommandGrant adds either a `once` (in-memory) or `workspace` (persistent) host command grant.
func (e *Engine) AddHostCommandGrant(workspacePath string, argvPrefix []string, cwd, lifetime, rationale string) (HostCommandGrant, error) {
	if len(argvPrefix) == 0 || strings.TrimSpace(argvPrefix[0]) == "" {
		return HostCommandGrant{}, errors.New("argv must be non-empty")
	}
	if lifetime == "" {
		lifetime = "once"
	}
	if lifetime != "once" && lifetime != "workspace" {
		return HostCommandGrant{}, fmt.Errorf("invalid lifetime %q", lifetime)
	}
	_, wsID, canon := e.layout.ProjectFilePath(workspacePath)
	grant := HostCommandGrant{
		ID:         e.nextID("hcmd"),
		ArgvPrefix: append([]string(nil), argvPrefix...),
		Cwd:        paths.RealPathClean(cwd),
		Lifetime:   lifetime,
		Rationale:  strings.TrimSpace(rationale),
		CreatedAt:  time.Now().UTC().Format(time.RFC3339Nano),
	}

	e.mu.Lock()
	if lifetime == "once" {
		e.ephemeralHostCmds[wsID] = append(e.ephemeralHostCmds[wsID], grant)
		e.mu.Unlock()
		e.notifyChange()
		return grant, nil
	}

	prof, filePath, _ := e.getOrCreateProjectLocked(canon)
	prof.HostCommands = append(prof.HostCommands, grant)
	if err := e.saveProjectLocked(prof, filePath); err != nil {
		e.mu.Unlock()
		return HostCommandGrant{}, err
	}
	e.mu.Unlock()
	e.notifyChange()
	e.notifyProjectChange(canon)
	return grant, nil
}

// SetHostCommandLifetime toggles a host command grant between `once` and `workspace`.
func (e *Engine) SetHostCommandLifetime(workspacePath, grantID, newLifetime string) (HostCommandGrant, error) {
	if newLifetime != "once" && newLifetime != "workspace" {
		return HostCommandGrant{}, fmt.Errorf("invalid lifetime %q", newLifetime)
	}
	filePath, wsID, canon := e.layout.ProjectFilePath(workspacePath)

	e.mu.Lock()
	// Check ephemeral first
	ephList := e.ephemeralHostCmds[wsID]
	for i, hc := range ephList {
		if hc.ID == grantID {
			hc.Lifetime = newLifetime
			if newLifetime == "workspace" {
				e.ephemeralHostCmds[wsID] = append(ephList[:i], ephList[i+1:]...)
				prof, _, _ := e.getOrCreateProjectLocked(canon)
				prof.HostCommands = append(prof.HostCommands, hc)
				if err := e.saveProjectLocked(prof, filePath); err != nil {
					e.mu.Unlock()
					return HostCommandGrant{}, err
				}
			} else {
				e.ephemeralHostCmds[wsID][i] = hc
			}
			e.mu.Unlock()
			e.notifyChange()
			return hc, nil
		}
	}

	// Check persistent project profile
	prof, ok := e.projects[wsID]
	if ok && prof != nil {
		for i, hc := range prof.HostCommands {
			if hc.ID == grantID {
				hc.Lifetime = newLifetime
				if newLifetime == "once" {
					prof.HostCommands = append(prof.HostCommands[:i], prof.HostCommands[i+1:]...)
					if err := e.saveProjectLocked(prof, filePath); err != nil {
						e.mu.Unlock()
						return HostCommandGrant{}, err
					}
					e.ephemeralHostCmds[wsID] = append(e.ephemeralHostCmds[wsID], hc)
				} else {
					prof.HostCommands[i] = hc
					if err := e.saveProjectLocked(prof, filePath); err != nil {
						e.mu.Unlock()
						return HostCommandGrant{}, err
					}
				}
				e.mu.Unlock()
				e.notifyChange()
				return hc, nil
			}
		}
	}
	e.mu.Unlock()
	return HostCommandGrant{}, fmt.Errorf("%w: %s", ErrRuleNotFound, grantID)
}

// MatchHostCommand checks whether argv matches a persistent `workspace` or unconsumed `once` grant.
func (e *Engine) MatchAndConsumeHostCommand(workspacePath string, argv []string) (*HostCommandGrant, bool) {
	if len(argv) == 0 {
		return nil, false
	}
	_, wsID, _ := e.layout.ProjectFilePath(workspacePath)
	e.mu.Lock()
	defer e.mu.Unlock()

	if prof, ok := e.projects[wsID]; ok && prof != nil {
		for _, hc := range prof.HostCommands {
			if hasArgvPrefix(argv, hc.ArgvPrefix) {
				cp := hc
				return &cp, true
			}
		}
	}
	eph := e.ephemeralHostCmds[wsID]
	for i := range eph {
		if !eph[i].Consumed && hasArgvPrefix(argv, eph[i].ArgvPrefix) {
			eph[i].Consumed = true
			cp := eph[i]
			go e.notifyChange()
			return &cp, true
		}
	}
	return nil, false
}

func hasArgvPrefix(argv, prefix []string) bool {
	if len(prefix) == 0 || len(argv) < len(prefix) {
		return false
	}
	for i := range prefix {
		if argv[i] != prefix[i] {
			return false
		}
	}
	return true
}

// SetGrantProvenance attaches originating tool-call and session provenance to an existing project or ephemeral grant.
func (e *Engine) SetGrantProvenance(workspacePath, grantID, toolCallID, sessionKey string) {
	grantID = strings.TrimSpace(grantID)
	toolCallID = strings.TrimSpace(toolCallID)
	sessionKey = strings.TrimSpace(sessionKey)
	if grantID == "" || (toolCallID == "" && sessionKey == "") {
		return
	}
	filePath, wsID, _ := e.layout.ProjectFilePath(workspacePath)

	e.mu.Lock()
	updatedPersistent := false
	for i := range e.ephemeralRules {
		if e.ephemeralRules[i].ID == grantID {
			if toolCallID != "" {
				e.ephemeralRules[i].SourceToolCallID = toolCallID
			}
			if sessionKey != "" {
				e.ephemeralRules[i].SourceSessionKey = sessionKey
			}
			e.mu.Unlock()
			e.notifyChange()
			return
		}
	}
	for i := range e.ephemeralMounts[wsID] {
		if e.ephemeralMounts[wsID][i].ID == grantID {
			if toolCallID != "" {
				e.ephemeralMounts[wsID][i].SourceToolCallID = toolCallID
			}
			if sessionKey != "" {
				e.ephemeralMounts[wsID][i].SourceSessionKey = sessionKey
			}
			e.mu.Unlock()
			e.notifyChange()
			return
		}
	}
	if lh := e.ephemeralLocalhost[wsID]; lh != nil && lh.ID == grantID {
		if toolCallID != "" {
			lh.SourceToolCallID = toolCallID
		}
		if sessionKey != "" {
			lh.SourceSessionKey = sessionKey
		}
		e.mu.Unlock()
		e.notifyChange()
		return
	}
	for i := range e.ephemeralMCPTools[wsID] {
		if e.ephemeralMCPTools[wsID][i].ID == grantID {
			if toolCallID != "" {
				e.ephemeralMCPTools[wsID][i].SourceToolCallID = toolCallID
			}
			if sessionKey != "" {
				e.ephemeralMCPTools[wsID][i].SourceSessionKey = sessionKey
			}
			e.mu.Unlock()
			e.notifyChange()
			return
		}
	}
	for i := range e.ephemeralHostCmds[wsID] {
		if e.ephemeralHostCmds[wsID][i].ID == grantID {
			if toolCallID != "" {
				e.ephemeralHostCmds[wsID][i].SourceToolCallID = toolCallID
			}
			if sessionKey != "" {
				e.ephemeralHostCmds[wsID][i].SourceSessionKey = sessionKey
			}
			e.mu.Unlock()
			e.notifyChange()
			return
		}
	}
	if prof := e.projects[wsID]; prof != nil {
		for i := range prof.FilesystemMounts {
			if prof.FilesystemMounts[i].ID == grantID {
				if toolCallID != "" {
					prof.FilesystemMounts[i].SourceToolCallID = toolCallID
				}
				if sessionKey != "" {
					prof.FilesystemMounts[i].SourceSessionKey = sessionKey
				}
				updatedPersistent = true
			}
		}
		if prof.Localhost != nil && prof.Localhost.ID == grantID {
			if toolCallID != "" {
				prof.Localhost.SourceToolCallID = toolCallID
			}
			if sessionKey != "" {
				prof.Localhost.SourceSessionKey = sessionKey
			}
			updatedPersistent = true
		}
		for i := range prof.DotenvPolicy.DirectFiles {
			if prof.DotenvPolicy.DirectFiles[i].ID == grantID {
				if toolCallID != "" {
					prof.DotenvPolicy.DirectFiles[i].SourceToolCallID = toolCallID
				}
				if sessionKey != "" {
					prof.DotenvPolicy.DirectFiles[i].SourceSessionKey = sessionKey
				}
				updatedPersistent = true
			}
		}
		for i := range prof.AllowedMCPTools {
			if prof.AllowedMCPTools[i].ID == grantID {
				if toolCallID != "" {
					prof.AllowedMCPTools[i].SourceToolCallID = toolCallID
				}
				if sessionKey != "" {
					prof.AllowedMCPTools[i].SourceSessionKey = sessionKey
				}
				updatedPersistent = true
			}
		}
		for i := range prof.SSHHosts {
			if prof.SSHHosts[i].ID == grantID {
				if toolCallID != "" {
					prof.SSHHosts[i].SourceToolCallID = toolCallID
				}
				if sessionKey != "" {
					prof.SSHHosts[i].SourceSessionKey = sessionKey
				}
				updatedPersistent = true
			}
		}
		for i := range prof.HostCommands {
			if prof.HostCommands[i].ID == grantID {
				if toolCallID != "" {
					prof.HostCommands[i].SourceToolCallID = toolCallID
				}
				if sessionKey != "" {
					prof.HostCommands[i].SourceSessionKey = sessionKey
				}
				updatedPersistent = true
			}
		}
		if updatedPersistent {
			_ = e.saveProjectLocked(prof, filePath)
		}
	}
	e.mu.Unlock()
	if updatedPersistent {
		e.notifyChange()
	}
}

// RevokeProjectGrant removes any grant matching grantID across all 6 project trust categories.
func (e *Engine) RevokeProjectGrant(workspacePath, grantID string) (string, error) {
	grantID = strings.TrimSpace(grantID)
	if grantID == "" {
		return "", fmt.Errorf("%w: empty grant id", ErrRuleNotFound)
	}
	filePath, wsID, canon := e.layout.ProjectFilePath(workspacePath)

	e.mu.Lock()
	for i, r := range e.ephemeralRules {
		if !r.consumed && r.ID == grantID {
			e.ephemeralRules = append(e.ephemeralRules[:i], e.ephemeralRules[i+1:]...)
			e.mu.Unlock()
			e.notifyChange()
			return "network_rule", nil
		}
	}
	if eph := e.ephemeralMounts[wsID]; len(eph) > 0 {
		for i, m := range eph {
			if m.ID == grantID {
				e.ephemeralMounts[wsID] = append(eph[:i], eph[i+1:]...)
				e.mu.Unlock()
				e.notifyChange()
				e.notifyProjectChange(canon)
				return "filesystem_mount", nil
			}
		}
	}
	if lh := e.ephemeralLocalhost[wsID]; lh != nil && (lh.ID == grantID || grantID == "localhost") {
		delete(e.ephemeralLocalhost, wsID)
		e.mu.Unlock()
		e.notifyChange()
		e.notifyProjectChange(canon)
		return "localhost", nil
	}
	if eph := e.ephemeralMCPTools[wsID]; len(eph) > 0 {
		for i, m := range eph {
			if m.ID == grantID {
				e.ephemeralMCPTools[wsID] = append(eph[:i], eph[i+1:]...)
				e.mu.Unlock()
				e.notifyChange()
				e.notifyProjectChange(canon)
				return "mcp_tool", nil
			}
		}
	}
	if eph := e.ephemeralCreds[wsID]; len(eph) > 0 {
		for i, c := range eph {
			if c.ID == grantID {
				e.ephemeralCreds[wsID] = append(eph[:i], eph[i+1:]...)
				e.mu.Unlock()
				e.notifyChange()
				e.notifyProjectChange(canon)
				return "credential_binding", nil
			}
		}
	}
	if eph := e.ephemeralHostCmds[wsID]; len(eph) > 0 {
		for i, hc := range eph {
			if hc.ID == grantID {
				e.ephemeralHostCmds[wsID] = append(eph[:i], eph[i+1:]...)
				e.mu.Unlock()
				e.notifyChange()
				return "host_command", nil
			}
		}
	}

	prof, ok := e.projects[wsID]
	if !ok || prof == nil {
		e.mu.Unlock()
		return "", fmt.Errorf("%w: %s", ErrRuleNotFound, grantID)
	}

	category := ""
	for i, r := range prof.NetworkRules {
		if r.ID == grantID {
			prof.NetworkRules = append(prof.NetworkRules[:i], prof.NetworkRules[i+1:]...)
			category = "network_rule"
			break
		}
	}
	if category == "" {
		for i, m := range prof.FilesystemMounts {
			if m.ID == grantID {
				prof.FilesystemMounts = append(prof.FilesystemMounts[:i], prof.FilesystemMounts[i+1:]...)
				category = "filesystem_mount"
				break
			}
		}
	}
	if category == "" && prof.Localhost != nil && (prof.Localhost.ID == grantID || grantID == "localhost") {
		prof.Localhost = nil
		category = "localhost"
	}
	if category == "" {
		for i, s := range prof.SSHHosts {
			if s.ID == grantID {
				prof.SSHHosts = append(prof.SSHHosts[:i], prof.SSHHosts[i+1:]...)
				category = "ssh_host"
				break
			}
		}
	}
	if category == "" {
		for i, d := range prof.DotenvPolicy.DirectFiles {
			if d.ID == grantID {
				prof.DotenvPolicy.DirectFiles = append(prof.DotenvPolicy.DirectFiles[:i], prof.DotenvPolicy.DirectFiles[i+1:]...)
				category = "dotenv_file"
				break
			}
		}
	}
	if category == "" {
		for i, m := range prof.AllowedMCPTools {
			if m.ID == grantID {
				prof.AllowedMCPTools = append(prof.AllowedMCPTools[:i], prof.AllowedMCPTools[i+1:]...)
				category = "mcp_tool"
				break
			}
		}
	}
	if category == "" {
		for i, c := range prof.CredentialBindings {
			if c.ID == grantID {
				prof.CredentialBindings = append(prof.CredentialBindings[:i], prof.CredentialBindings[i+1:]...)
				category = "credential_binding"
				break
			}
		}
	}
	if category == "" {
		for i, h := range prof.HostCommands {
			if h.ID == grantID {
				prof.HostCommands = append(prof.HostCommands[:i], prof.HostCommands[i+1:]...)
				category = "host_command"
				break
			}
		}
	}
	if category == "" {
		e.mu.Unlock()
		return "", fmt.Errorf("%w: %s", ErrRuleNotFound, grantID)
	}
	if err := e.saveProjectLocked(prof, filePath); err != nil {
		e.mu.Unlock()
		return "", err
	}
	e.mu.Unlock()
	e.notifyChange()
	e.notifyProjectChange(canon)
	return category, nil
}

// ResetProject deletes the project's persistent YAML profile and clears ephemeral grants, restoring zero-trust.
func (e *Engine) ResetProject(workspacePath string) error {
	filePath, wsID, canon := e.layout.ProjectFilePath(workspacePath)
	e.mu.Lock()
	delete(e.projects, wsID)
	delete(e.projectBypassExpiresAt, wsID)
	delete(e.projectBypassPaths, wsID)
	delete(e.ephemeralHostCmds, wsID)
	delete(e.ephemeralCreds, wsID)
	delete(e.ephemeralMCPTools, wsID)
	delete(e.ephemeralMounts, wsID)
	delete(e.ephemeralLocalhost, wsID)
	if canon != "" {
		kept := e.ephemeralRules[:0]
		for _, r := range e.ephemeralRules {
			if r.normWorkspace != "" && (r.normWorkspace == canon || strings.HasPrefix(r.normWorkspace, canon+string(filepath.Separator))) {
				continue
			}
			kept = append(kept, r)
		}
		e.ephemeralRules = kept
	}
	err := os.Remove(filePath)
	if err != nil && !os.IsNotExist(err) {
		e.mu.Unlock()
		return err
	}
	e.mu.Unlock()
	e.notifyChange()
	e.notifyProjectChange(canon)
	return nil
}

// ListRules returns global rules, all project L7 rules, and active ephemeral rules.
func (e *Engine) ListRules() (persistent []Rule, ephemeral []Rule) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	persistent = append([]Rule(nil), e.globalRules...)
	for _, prof := range e.projects {
		persistent = append(persistent, prof.NetworkRules...)
	}
	for _, r := range e.ephemeralRules {
		if !r.consumed {
			ephemeral = append(ephemeral, r)
		}
	}
	return persistent, ephemeral
}

func (e *Engine) AddEphemeralRule(r Rule) (Rule, error) {
	if r.ID == "" {
		seq := e.seqCounter.Add(1)
		r.ID = fmt.Sprintf("eph-%s-%d", r.Scope.Type, seq)
	}
	if r.CreatedAt == "" {
		r.CreatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if err := ValidateAndCompile(&r, true); err != nil {
		return Rule{}, err
	}
	r.ephemeralSeq = e.seqCounter.Add(1)
	e.mu.Lock()
	e.ephemeralRules = append(e.ephemeralRules, r)
	e.mu.Unlock()
	e.notifyChange()
	return r, nil
}

func (e *Engine) GetPersistentRule(ruleID string) (Rule, bool) {
	id := strings.TrimSpace(ruleID)
	if id == "" {
		return Rule{}, false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	for _, r := range e.globalRules {
		if r.ID == id {
			return r, true
		}
	}
	for _, prof := range e.projects {
		for _, r := range prof.NetworkRules {
			if r.ID == id {
				return r, true
			}
		}
	}
	return Rule{}, false
}

// AddPersistentRule routes workspace-scoped rules to projects/<workspace-id>.yaml and global/harness rules to rules.yaml.
func (e *Engine) AddPersistentRule(r Rule) (Rule, error) {
	if r.Scope.Type == ScopeWorkspace && strings.TrimSpace(r.Scope.Workspace) != "" {
		return e.AddProjectNetworkRule(r.Scope.Workspace, r)
	}
	if r.ID == "" {
		r.ID = e.nextID("rule")
	}
	if r.CreatedAt == "" {
		r.CreatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if err := ValidateAndCompile(&r, false); err != nil {
		return Rule{}, err
	}

	e.mu.Lock()
	next := make([]Rule, 0, len(e.globalRules)+1)
	replaced := false
	for _, ex := range e.globalRules {
		if ex.ID == r.ID {
			next = append(next, r)
			replaced = true
		} else {
			next = append(next, ex)
		}
	}
	if !replaced {
		next = append(next, r)
	}
	rf := RulesFile{Version: 1, Rules: next}
	out, err := yaml.Marshal(&rf)
	if err != nil {
		e.mu.Unlock()
		return Rule{}, err
	}
	if err := paths.WritePrivateFile(e.layout.RulesPath, out); err != nil {
		e.mu.Unlock()
		return Rule{}, err
	}
	e.globalRules = next
	e.mu.Unlock()
	e.notifyChange()
	return r, nil
}

func (e *Engine) RemoveRule(ruleID string) (Rule, error) {
	id := strings.TrimSpace(ruleID)
	if id == "" {
		return Rule{}, fmt.Errorf("%w: empty rule id", ErrRuleNotFound)
	}

	e.mu.Lock()
	for i, r := range e.ephemeralRules {
		if !r.consumed && r.ID == id {
			e.ephemeralRules = append(e.ephemeralRules[:i], e.ephemeralRules[i+1:]...)
			e.mu.Unlock()
			e.notifyChange()
			return r, nil
		}
	}
	for i, r := range e.globalRules {
		if r.ID == id {
			next := append([]Rule(nil), e.globalRules[:i]...)
			next = append(next, e.globalRules[i+1:]...)
			rf := RulesFile{Version: 1, Rules: next}
			out, err := yaml.Marshal(&rf)
			if err != nil {
				e.mu.Unlock()
				return Rule{}, err
			}
			if err := paths.WritePrivateFile(e.layout.RulesPath, out); err != nil {
				e.mu.Unlock()
				return Rule{}, err
			}
			e.globalRules = next
			e.mu.Unlock()
			e.notifyChange()
			return r, nil
		}
	}
	for _, prof := range e.projects {
		for i, r := range prof.NetworkRules {
			if r.ID == id {
				filePath, _, canon := e.layout.ProjectFilePath(prof.WorkspacePath)
				prof.NetworkRules = append(prof.NetworkRules[:i], prof.NetworkRules[i+1:]...)
				if err := e.saveProjectLocked(prof, filePath); err != nil {
					e.mu.Unlock()
					return Rule{}, err
				}
				e.mu.Unlock()
				e.notifyChange()
				e.notifyProjectChange(canon)
				return r, nil
			}
		}
	}
	e.mu.Unlock()
	return Rule{}, fmt.Errorf("%w: %q", ErrRuleNotFound, id)
}

func (e *Engine) EvaluateConnect(in EvalInput) EvalDecision {
	now := time.Now()
	normIn := normalizeInput(in)

	e.mu.Lock()
	mode, modeSrc, _ := e.effectiveEvalModeLocked(normIn.Workspace, now)
	if mode == ProjectModeLockdown {
		e.mu.Unlock()
		return EvalDecision{
			Action:         ActionDeny,
			DecisionSource: modeSrc,
			Mode:           mode,
		}
	}

	var bestRule *Rule
	var bestSpec Specificity

	checkL4 := func(r *Rule) {
		if r.consumed {
			return
		}
		if r.Action != ActionPassthrough && r.Action != ActionDeny {
			return
		}
		if r.Action == ActionDeny && (len(r.normMethods) > 0 || (r.Match.Path != "" && r.Match.Path != "/**") || len(r.Match.Headers) > 0) {
			return
		}
		if !matchesScope(r, normIn) || !matchesHostPort(r, normIn.Host, normIn.Port) {
			return
		}
		sp := ComputeSpecificity(r)
		if bestRule == nil || sp.Compare(bestSpec) > 0 {
			cp := *r
			bestRule = &cp
			bestSpec = sp
		}
	}

	for i := range e.globalRules {
		checkL4(&e.globalRules[i])
	}
	for _, prof := range e.projects {
		for i := range prof.NetworkRules {
			checkL4(&prof.NetworkRules[i])
		}
	}
	for i := range e.ephemeralRules {
		checkL4(&e.ephemeralRules[i])
	}
	e.mu.Unlock()

	if bestRule != nil && (bestRule.Action == ActionPassthrough || bestRule.Action == ActionDeny) {
		return EvalDecision{
			Action:         bestRule.Action,
			DecisionSource: "rule:" + bestRule.ID,
			MatchedRuleID:  bestRule.ID,
			Specificity:    bestSpec,
			Mode:           mode,
		}
	}
	return EvalDecision{
		Action:         ActionAsk,
		DecisionSource: "stage1:mitm",
		Mode:           mode,
	}
}

func (e *Engine) EvaluateL7(in EvalInput) EvalDecision {
	now := time.Now()
	normIn := normalizeInput(in)

	e.mu.Lock()
	mode, modeSrc, _ := e.effectiveEvalModeLocked(normIn.Workspace, now)
	if mode == ProjectModeLockdown {
		e.mu.Unlock()
		return EvalDecision{
			Action:         ActionDeny,
			DecisionSource: modeSrc,
			Mode:           mode,
		}
	}
	if mode == ProjectModeBypass {
		e.mu.Unlock()
		return EvalDecision{
			Action:         ActionAllow,
			DecisionSource: modeSrc,
			Mode:           mode,
		}
	}

	for i := range e.ephemeralRules {
		r := &e.ephemeralRules[i]
		if r.consumed || r.Scope.Type != ScopeOnce {
			continue
		}
		if matchesL7Rule(r, normIn) {
			r.consumed = true
			id := r.ID
			sp := ComputeSpecificity(r)
			e.mu.Unlock()
			go e.notifyChange()
			return EvalDecision{
				Action:         ActionAllow,
				DecisionSource: "prompt:allow_once",
				MatchedRuleID:  id,
				Specificity:    sp,
				Mode:           mode,
			}
		}
	}

	var bestRule *Rule
	var bestSpec Specificity
	var bestIsEphemeral bool

	consider := func(r *Rule, isEph bool) {
		if r.consumed || r.Action == ActionPassthrough {
			return
		}
		if !matchesL7Rule(r, normIn) {
			return
		}
		sp := ComputeSpecificity(r)
		if bestRule == nil || sp.Compare(bestSpec) > 0 {
			cp := *r
			bestRule = &cp
			bestSpec = sp
			bestIsEphemeral = isEph
		}
	}

	for i := range e.globalRules {
		consider(&e.globalRules[i], false)
	}
	for _, prof := range e.projects {
		for i := range prof.NetworkRules {
			consider(&prof.NetworkRules[i], false)
		}
	}
	for i := range e.ephemeralRules {
		consider(&e.ephemeralRules[i], true)
	}
	e.mu.Unlock()

	if bestRule != nil && bestRule.Action != ActionAsk {
		src := "rule:" + bestRule.ID
		if bestRule.Scope.Type == ScopeWorkspace {
			src = "project:" + bestRule.ID
		} else if bestIsEphemeral && bestRule.Scope.Type == ScopeSession {
			src = "prompt:allow_session"
		}
		return EvalDecision{
			Action:         bestRule.Action,
			DecisionSource: src,
			MatchedRuleID:  bestRule.ID,
			Specificity:    bestSpec,
			Mode:           mode,
		}
	}

	if mode == ProjectModeSteady {
		var matchedID string
		if bestRule != nil {
			matchedID = bestRule.ID
		}
		return EvalDecision{
			Action:         ActionDeny,
			DecisionSource: "mode:steady",
			MatchedRuleID:  matchedID,
			Specificity:    bestSpec,
			Mode:           mode,
		}
	}

	var matchedID string
	src := "default:ask"
	if bestRule != nil {
		matchedID = bestRule.ID
		src = "rule:" + bestRule.ID
	}
	return EvalDecision{
		Action:         ActionAsk,
		DecisionSource: src,
		MatchedRuleID:  matchedID,
		Specificity:    bestSpec,
		Mode:           mode,
	}
}

// MatchHostGlob matches exact hostnames or "*.domain.tld" globs.
func MatchHostGlob(pattern, host string) bool {
	pattern = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(pattern), "."))
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if pattern == "" || host == "" {
		return false
	}
	if pattern == "*" {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:]
		return strings.HasSuffix(host, suffix) && len(host) > len(suffix)
	}
	return host == pattern
}

func normalizeInput(in EvalInput) EvalInput {
	in.Host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(in.Host), "."))
	in.Method = strings.ToUpper(strings.TrimSpace(in.Method))
	if in.Path == "" {
		in.Path = "/"
	}
	if in.Workspace != "" {
		in.Workspace = paths.RealPathClean(in.Workspace)
	}
	return in
}

func matchesScope(r *Rule, in EvalInput) bool {
	switch r.Scope.Type {
	case ScopeGlobal:
		return true
	case ScopeHarness:
		return strings.EqualFold(r.Scope.Harness, in.Harness)
	case ScopeWorkspace:
		if r.Scope.Harness != "" && !strings.EqualFold(r.Scope.Harness, in.Harness) {
			return false
		}
		if in.Workspace == "" || r.normWorkspace == "" {
			return false
		}
		return in.Workspace == r.normWorkspace || strings.HasPrefix(in.Workspace, r.normWorkspace+string(filepath.Separator))
	case ScopeSession, ScopeOnce:
		if r.Scope.SessionKey != "" {
			return r.Scope.SessionKey == in.SessionKey
		}
		if r.normWorkspace != "" && in.Workspace != "" {
			return in.Workspace == r.normWorkspace || strings.HasPrefix(in.Workspace, r.normWorkspace+string(filepath.Separator))
		}
		return false
	default:
		return false
	}
}

func matchesHostPort(r *Rule, host string, port int) bool {
	if r.Match.Port > 0 && r.Match.Port != port {
		return false
	}
	rh := r.normHost
	if rh == "" || rh == "*" {
		return true
	}
	return MatchHostGlob(rh, host)
}

func matchesL7Rule(r *Rule, in EvalInput) bool {
	if !matchesScope(r, in) {
		return false
	}
	if !matchesHostPort(r, in.Host, in.Port) {
		return false
	}
	if len(r.normMethods) > 0 {
		if _, ok := r.normMethods[in.Method]; !ok {
			return false
		}
	}
	if r.compiledPathRe != nil {
		target := in.Path
		if r.pathIncludesQ && in.RawQuery != "" {
			target = in.Path + "?" + in.RawQuery
		}
		if !r.compiledPathRe.MatchString(target) {
			return false
		}
	}
	for hk, hm := range r.Match.Headers {
		vals := getHeaderValuesCaseInsensitive(in.Headers, hk)
		present := len(vals) > 0
		if hm.Present != nil && *hm.Present != present {
			return false
		}
		if hm.Exact != nil {
			matched := false
			for _, v := range vals {
				if v == *hm.Exact {
					matched = true
					break
				}
			}
			if !matched {
				return false
			}
		}
		if hm.compiledRe != nil {
			matched := false
			for _, v := range vals {
				if hm.compiledRe.MatchString(v) {
					matched = true
					break
				}
			}
			if !matched {
				return false
			}
		}
	}
	return true
}

func getHeaderValuesCaseInsensitive(h http.Header, key string) []string {
	if len(h) == 0 {
		return nil
	}
	if vals := h.Values(key); len(vals) > 0 {
		return vals
	}
	for k, vals := range h {
		if strings.EqualFold(k, key) {
			return vals
		}
	}
	return nil
}

func dedupStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
