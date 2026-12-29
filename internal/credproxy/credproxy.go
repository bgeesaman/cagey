package credproxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/bgeesaman/cagey/internal/paths"
	"github.com/bgeesaman/cagey/internal/proxy"
	"github.com/bgeesaman/cagey/internal/trust"
	yaml "github.com/bgeesaman/cagey/internal/yamlmini"
)

var genericSyntheticMarkerRe = regexp.MustCompile(`(ya29\.cagey_[0-9a-f]{12,}|AKIACAGEY[A-Z0-9]{11}|cagey_sigv4_[0-9a-f]{12,}|cagey_sess_[0-9a-f]{12,}|ghp_cagey_[0-9a-f]{12,}|cagey_env_[A-Za-z0-9_-]{8,}|sk-cagey-[A-Za-z0-9_-]{8,})`)

// ProviderSpec defines a named host credential provider in private/credentials.yaml.
type ProviderSpec struct {
	Type           string   `yaml:"type" json:"type"` // gcloud | aws | gh | dotenv | command
	Profile        string   `yaml:"profile,omitempty" json:"profile,omitempty"`
	Region         string   `yaml:"region,omitempty" json:"region,omitempty"`
	ProjectID      string   `yaml:"project_id,omitempty" json:"projectId,omitempty"`
	Account        string   `yaml:"account,omitempty" json:"account,omitempty"`
	ExcludeAccount bool     `yaml:"exclude_account,omitempty" json:"excludeAccount,omitempty"`
	EnvVar         string   `yaml:"env_var,omitempty" json:"envVar,omitempty"`
	DotenvFile     string   `yaml:"dotenv_file,omitempty" json:"dotenvFile,omitempty"`
	CommandArgv    []string `yaml:"command_argv,omitempty" json:"commandArgv,omitempty"`
	DefaultHost    []string `yaml:"default_hosts,omitempty" json:"defaultHosts,omitempty"`
	TTLSeconds     int      `yaml:"ttl_seconds,omitempty" json:"ttlSeconds,omitempty"`
}

type CredentialsFile struct {
	Version   int                     `yaml:"version" json:"version"`
	Providers map[string]ProviderSpec `yaml:"providers" json:"providers"`
}

const defaultCredentialsYAML = `version: 1
# Host credential provider definitions for cagey (zero credentials projected until bound per project).
providers:
  "gcloud:default":
    type: gcloud
    default_hosts: ["*.googleapis.com", "googleapis.com"]
    ttl_seconds: 300
  "gh:default":
    type: gh
    default_hosts: ["api.github.com", "github.com", "uploads.github.com"]
    ttl_seconds: 300
  "aws:default":
    type: aws
    profile: default
    region: us-east-1
    default_hosts: ["*.amazonaws.com", "amazonaws.com"]
    ttl_seconds: 300
`

func EnsureCredentialsFile(credPath string) error {
	if _, err := os.Stat(credPath); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("stat credentials.yaml %s: %w", credPath, err)
	}
	return paths.WritePrivateFile(credPath, []byte(defaultCredentialsYAML))
}

// HostResolvers allows automated tests to inject deterministic mock host credential resolvers
// without invoking live host CLIs (`gcloud`, `aws`, `gh`).
type HostResolvers struct {
	ResolveGH      func(ctx context.Context, profile string) (token string, ttl time.Duration, err error)
	ResolveGCloud  func(ctx context.Context, profile string) (token, projectID, account string, ttl time.Duration, err error)
	ResolveAWS     func(ctx context.Context, profile, region string) (AWSCredentials, error)
	ResolveCommand func(ctx context.Context, argv []string, workspacePath string) (secret string, ttl time.Duration, err error)
}

type syntheticLease struct {
	SessionID     string
	WorkspacePath string
	BindingID     string // e.g. "gcloud:default" or "dotenv:OPENAI_API_KEY"
	Provider      string
	Profile       string
	EnvVar        string
	DotenvFile    string
	PinnedHosts   []string

	// Synthetic markers injected into sandbox
	PrimaryToken   string
	AWSKeyID       string
	AWSSecretKey   string
	AWSSessionTok  string
	AWSRegion      string
}

type cachedSecret struct {
	value     string
	projectID string
	account   string
	aws       AWSCredentials
	expiresAt time.Time
}

type Manager struct {
	layout    *paths.Layout
	resolvers HostResolvers

	mu        sync.RWMutex
	specs     map[string]ProviderSpec
	bySession map[string][]*syntheticLease // sessionID -> active leases
	byMarker  map[string]*syntheticLease   // synthetic token/key -> lease
	cache     map[string]cachedSecret
}

type Options struct {
	Layout    *paths.Layout
	Resolvers HostResolvers
}

func NewManager(opts Options) (*Manager, error) {
	if opts.Layout == nil {
		return nil, errors.New("credproxy.NewManager requires Layout")
	}
	if err := opts.Layout.EnsureDirs(); err != nil {
		return nil, err
	}
	if err := EnsureCredentialsFile(opts.Layout.CredentialsPath); err != nil {
		return nil, err
	}
	m := &Manager{
		layout:    opts.Layout,
		resolvers: opts.Resolvers,
		specs:     make(map[string]ProviderSpec),
		bySession: make(map[string][]*syntheticLease),
		byMarker:  make(map[string]*syntheticLease),
		cache:     make(map[string]cachedSecret),
	}
	_ = m.ReloadSpecs()
	return m, nil
}

func (m *Manager) ReloadSpecs() error {
	data, err := os.ReadFile(m.layout.CredentialsPath)
	if err != nil {
		return err
	}
	var cf CredentialsFile
	if err := yaml.Unmarshal(data, &cf); err != nil {
		return err
	}
	m.mu.Lock()
	if cf.Providers != nil {
		m.specs = cf.Providers
	}
	m.mu.Unlock()
	return nil
}

// PrepareSessionCredentials mints 1:1 shape-compatible synthetic tokens in memory (never persisted to disk/SQLite)
// and writes synthetic gcloud/aws shim files into `sessionPublicDir` for bindings explicitly granted to `workspacePath`.
func (m *Manager) PrepareSessionCredentials(
	ctx context.Context,
	sessionID, workspacePath, sessionPublicDir string,
	bindings []trust.CredentialBinding,
) (map[string]string, error) {
	if len(bindings) == 0 {
		return map[string]string{}, nil
	}

	m.mu.Lock()
	// Reuse existing session leases when binding matches so background subshells in the same session keep valid markers!
	existing := m.bySession[sessionID]
	existingByBinding := make(map[string]*syntheticLease, len(existing))
	for _, l := range existing {
		existingByBinding[l.BindingID] = l
	}

	envOut := make(map[string]string)
	var nextLeases []*syntheticLease

	for _, b := range bindings {
		prov := strings.ToLower(strings.TrimSpace(b.Provider))
		if prov == "ssh" {
			// SSH keys are handled by internal/sshagent
			continue
		}
		prof := strings.TrimSpace(b.Profile)
		if prof == "" {
			prof = "default"
		}
		bindLabel := fmt.Sprintf("%s:%s", prov, prof)
		if b.EnvVar != "" && prov == "dotenv" {
			bindLabel = fmt.Sprintf("dotenv:%s", b.EnvVar)
		}

		hosts := append([]string(nil), b.Hosts...)
		if len(hosts) == 0 {
			if sp, ok := m.specs[bindLabel]; ok && len(sp.DefaultHost) > 0 {
				hosts = append([]string(nil), sp.DefaultHost...)
			}
		}

		lease, ok := existingByBinding[bindLabel]
		if !ok {
			var err error
			lease, err = mintSyntheticLease(sessionID, workspacePath, bindLabel, b, hosts, m.specs[bindLabel])
			if err != nil {
				m.mu.Unlock()
				return nil, err
			}
			m.registerMarkersLocked(lease)
		} else {
			lease.PinnedHosts = hosts
			lease.WorkspacePath = workspacePath
		}
		nextLeases = append(nextLeases, lease)

		switch prov {
		case "gh":
			envOut["GH_TOKEN"] = lease.PrimaryToken
			envOut["GITHUB_TOKEN"] = lease.PrimaryToken
			if ghDir := writeGHConfigShim(sessionPublicDir); ghDir != "" {
				envOut["GH_CONFIG_DIR"] = ghDir
			}

		case "gcloud":
			gcloudDir := filepath.Join(sessionPublicDir, "gcloud")
			adcPath := filepath.Join(gcloudDir, "application_default_credentials.json")
			var resolverProj, resolverAcct string
			if m.resolvers.ResolveGCloud != nil {
				if _, pID, ac, _, rErr := m.resolvers.ResolveGCloud(ctx, lease.Profile); rErr == nil {
					resolverProj = pID
					resolverAcct = ac
				}
			}
			_, projID, err := writeGCloudShim(gcloudDir, adcPath, lease, m.specs[bindLabel], resolverProj, resolverAcct)
			if err != nil {
				m.mu.Unlock()
				return nil, err
			}
			envOut["CLOUDSDK_CONFIG"] = gcloudDir
			if projID != "" {
				// Set GOOGLE_CLOUD_PROJECT for client libraries/SDKs, while leaving CLOUDSDK_CORE_PROJECT
				// unset so `gcloud` loads `project` from `configurations/config_<active>` and honors
				// in-sandbox `gcloud config set project` or `--project` overrides naturally.
				envOut["GOOGLE_CLOUD_PROJECT"] = projID
			}
			envOut["CLOUDSDK_AUTH_ACCESS_TOKEN"] = lease.PrimaryToken
			envOut["GOOGLE_OAUTH_ACCESS_TOKEN"] = lease.PrimaryToken
			envOut["GOOGLE_APPLICATION_CREDENTIALS"] = adcPath

		case "aws":
			awsDir := filepath.Join(sessionPublicDir, "aws")
			credFile := filepath.Join(awsDir, "credentials")
			cfgFile := filepath.Join(awsDir, "config")
			if err := writeAWSShim(awsDir, credFile, cfgFile, lease); err != nil {
				m.mu.Unlock()
				return nil, err
			}
			envOut["AWS_ACCESS_KEY_ID"] = lease.AWSKeyID
			envOut["AWS_SECRET_ACCESS_KEY"] = lease.AWSSecretKey
			envOut["AWS_SESSION_TOKEN"] = lease.AWSSessionTok
			envOut["AWS_REGION"] = lease.AWSRegion
			envOut["AWS_DEFAULT_REGION"] = lease.AWSRegion
			envOut["AWS_SHARED_CREDENTIALS_FILE"] = credFile
			envOut["AWS_CONFIG_FILE"] = cfgFile

		case "dotenv", "command":
			envKey := strings.TrimSpace(b.EnvVar)
			if envKey == "" {
				if sp, hasSpec := m.specs[bindLabel]; hasSpec && sp.EnvVar != "" {
					envKey = sp.EnvVar
				} else {
					envKey = prof
				}
			}
			if envKey != "" {
				envOut[envKey] = lease.PrimaryToken
			}
		}
	}

	m.bySession[sessionID] = nextLeases
	m.mu.Unlock()
	return envOut, nil
}

func mintSyntheticLease(
	sessionID, workspacePath, bindLabel string,
	b trust.CredentialBinding,
	hosts []string,
	spec ProviderSpec,
) (*syntheticLease, error) {
	prov := strings.ToLower(strings.TrimSpace(b.Provider))
	prof := strings.TrimSpace(b.Profile)
	if prof == "" {
		prof = "default"
	}

	l := &syntheticLease{
		SessionID:     sessionID,
		WorkspacePath: paths.RealPathClean(workspacePath),
		BindingID:     bindLabel,
		Provider:      prov,
		Profile:       prof,
		EnvVar:        strings.TrimSpace(b.EnvVar),
		DotenvFile:    strings.TrimSpace(b.DotenvFile),
		PinnedHosts:   hosts,
	}

	switch prov {
	case "gh":
		h, err := randHex(12) // 24 hex chars
		if err != nil {
			return nil, err
		}
		l.PrimaryToken = "ghp_cagey_" + h

	case "gcloud":
		h, err := randHex(16) // 32 hex chars
		if err != nil {
			return nil, err
		}
		l.PrimaryToken = "ya29.cagey_" + h

	case "aws":
		akSuffix, err := randUpperAlnum(11)
		if err != nil {
			return nil, err
		}
		skHex, err := randHex(16)
		if err != nil {
			return nil, err
		}
		stHex, err := randHex(12)
		if err != nil {
			return nil, err
		}
		region := spec.Region
		if region == "" {
			region = "us-east-1"
		}
		l.AWSKeyID = "AKIACAGEY" + akSuffix
		l.AWSSecretKey = "cagey_sigv4_" + skHex
		l.AWSSessionTok = "cagey_sess_" + stHex
		l.AWSRegion = region
		l.PrimaryToken = l.AWSKeyID

	case "dotenv", "command":
		keySlug := sanitizeEnvSlug(firstNonEmptyStr(b.EnvVar, spec.EnvVar, prof))
		h, err := randHex(10)
		if err != nil {
			return nil, err
		}
		// Preserve sk- prefix for OpenAI/Anthropic-style SDK validation when key name hints at it or real dotenv starts with sk-
		useSK := false
		if prov == "dotenv" {
			if rawVal, err := readDotenvKeyFromHost(workspacePath, firstNonEmptyStr(b.DotenvFile, spec.DotenvFile, ".env"), firstNonEmptyStr(b.EnvVar, prof)); err == nil {
				if strings.HasPrefix(rawVal, "sk-") {
					useSK = true
				}
			}
		}
		if useSK {
			l.PrimaryToken = fmt.Sprintf("sk-cagey-%s-%s", keySlug, h)
		} else {
			l.PrimaryToken = fmt.Sprintf("cagey_env_%s_%s", keySlug, h)
		}
	}
	return l, nil
}

func (m *Manager) registerMarkersLocked(l *syntheticLease) {
	if l.PrimaryToken != "" {
		m.byMarker[l.PrimaryToken] = l
	}
	if l.AWSKeyID != "" {
		m.byMarker[l.AWSKeyID] = l
	}
	if l.AWSSecretKey != "" {
		m.byMarker[l.AWSSecretKey] = l
	}
	if l.AWSSessionTok != "" {
		m.byMarker[l.AWSSessionTok] = l
	}
}

// CheckExfiltration scans request URL, query, headers (including decoded Basic auth!), and bodyPrefix
// for ANY synthetic `cagey_*` token sent to a non-pinned host.
func (m *Manager) CheckExfiltration(sessionID, workspacePath, host string, req *http.Request, bodyPrefix []byte) *proxy.ExfiltrationHit {
	var surfaces []string
	if req.URL != nil {
		surfaces = append(surfaces, req.URL.Path, req.URL.RawPath, req.URL.RawQuery)
		if decQ, err := url.QueryUnescape(req.URL.RawQuery); err == nil && decQ != req.URL.RawQuery {
			surfaces = append(surfaces, decQ)
		}
	}
	for _, vals := range req.Header {
		for _, v := range vals {
			surfaces = append(surfaces, v)
			if decoded, ok := tryDecodeBasicAuth(v); ok {
				surfaces = append(surfaces, decoded)
			}
		}
	}
	if len(bodyPrefix) > 0 {
		surfaces = append(surfaces, string(bodyPrefix))
	}

	combined := strings.Join(surfaces, "\n")
	if !strings.Contains(combined, "cagey_") && !strings.Contains(combined, "AKIACAGEY") && !strings.Contains(combined, "sk-cagey-") {
		return nil
	}

	matches := genericSyntheticMarkerRe.FindAllString(combined, -1)
	if len(matches) == 0 {
		return nil
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	for _, marker := range matches {
		lease, ok := m.byMarker[marker]
		if !ok {
			// Unknown or forged synthetic cagey marker leaving the box -> hard block!
			return &proxy.ExfiltrationHit{
				BindingID:  "unknown:synthetic",
				Provider:   "unknown",
				Marker:     marker,
				TargetHost: host,
				Summary:    fmt.Sprintf("Blocked unattributed synthetic cagey credential marker sent to %s", host),
			}
		}
		if !hostMatchesAny(lease.PinnedHosts, host) {
			return &proxy.ExfiltrationHit{
				BindingID:  lease.BindingID,
				Provider:   lease.Provider,
				Marker:     marker,
				TargetHost: host,
				Summary:    fmt.Sprintf("Credential exfiltration blocked: synthetic %s credential sent to non-pinned host %s (pinned: %s)", lease.BindingID, host, strings.Join(lease.PinnedHosts, ", ")),
			}
		}
	}
	return nil
}

// ApplyUpstreamCredentials swaps synthetic tokens for real short-lived host secrets (or recomputes AWS SigV4)
// on allowed pinned-host requests.
func (m *Manager) ApplyUpstreamCredentials(
	ctx context.Context,
	sessionID, workspacePath, host string,
	outReq *http.Request,
	fullBody []byte,
	bodyComplete bool,
) (bindingLabel string, newBody []byte, err error) {
	// 1. Check AWS SigV4 Authorization header first
	if parsedSigV4, ok := ParseSigV4Authorization(outReq.Header.Get("Authorization")); ok && strings.HasPrefix(parsedSigV4.AccessKeyID, "AKIACAGEY") {
		m.mu.RLock()
		lease := m.byMarker[parsedSigV4.AccessKeyID]
		m.mu.RUnlock()
		if lease == nil {
			return "", nil, fmt.Errorf("unknown synthetic AWS key %s", parsedSigV4.AccessKeyID)
		}
		if !hostMatchesAny(lease.PinnedHosts, host) {
			return "", nil, fmt.Errorf("synthetic AWS key %s not pinned to %s", lease.BindingID, host)
		}
		if !bodyComplete && outReq.Header.Get("X-Amz-Content-Sha256") != "UNSIGNED-PAYLOAD" {
			return "", nil, errors.New("AWS SigV4 request body exceeds proxy buffer without UNSIGNED-PAYLOAD")
		}
		realAWS, err := m.resolveAWSCredentials(ctx, lease)
		if err != nil {
			return "", nil, fmt.Errorf("resolve host AWS credentials (%s): %w", lease.BindingID, err)
		}
		if err := ResignRequestSigV4(outReq, fullBody, parsedSigV4, realAWS, time.Time{}); err != nil {
			return "", nil, fmt.Errorf("re-sign AWS SigV4: %w", err)
		}
		return lease.BindingID, nil, nil
	}

	// 2. Gather candidate leases active for this session/workspace whose pinned hosts match `host`
	m.mu.RLock()
	var candidates []*syntheticLease
	seen := make(map[string]struct{})
	for _, l := range m.bySession[sessionID] {
		if hostMatchesAny(l.PinnedHosts, host) {
			candidates = append(candidates, l)
			seen[l.PrimaryToken] = struct{}{}
		}
	}
	if workspacePath != "" {
		cleanWS := paths.RealPathClean(workspacePath)
		for _, list := range m.bySession {
			for _, l := range list {
				if _, dup := seen[l.PrimaryToken]; !dup && l.WorkspacePath == cleanWS && hostMatchesAny(l.PinnedHosts, host) {
					candidates = append(candidates, l)
					seen[l.PrimaryToken] = struct{}{}
				}
			}
		}
	}
	m.mu.RUnlock()

	if len(candidates) == 0 {
		return "", nil, nil
	}

	var matchedBinding string
	bodyStr := ""
	bodyMutated := false
	if bodyComplete && len(fullBody) > 0 {
		bodyStr = string(fullBody)
	}

	for _, lease := range candidates {
		if lease.Provider == "aws" || lease.PrimaryToken == "" {
			continue
		}
		present := requestContainsMarker(outReq, bodyStr, lease.PrimaryToken)
		if !present {
			continue
		}
		realSecret, err := m.resolveTokenSecret(ctx, lease)
		if err != nil {
			return "", nil, fmt.Errorf("resolve host credential (%s): %w", lease.BindingID, err)
		}
		swapMarkerInRequestHeadersAndQuery(outReq, lease.PrimaryToken, realSecret)
		if bodyStr != "" && strings.Contains(bodyStr, lease.PrimaryToken) {
			bodyStr = strings.ReplaceAll(bodyStr, lease.PrimaryToken, realSecret)
			bodyMutated = true
		}
		if matchedBinding == "" {
			matchedBinding = lease.BindingID
		}
	}

	if bodyMutated {
		return matchedBinding, []byte(bodyStr), nil
	}
	return matchedBinding, nil, nil
}

func requestContainsMarker(req *http.Request, bodyStr, marker string) bool {
	if req.URL != nil && (strings.Contains(req.URL.RawQuery, marker) || strings.Contains(req.URL.Path, marker)) {
		return true
	}
	for _, vals := range req.Header {
		for _, v := range vals {
			if strings.Contains(v, marker) {
				return true
			}
			if dec, ok := tryDecodeBasicAuth(v); ok && strings.Contains(dec, marker) {
				return true
			}
		}
	}
	return bodyStr != "" && strings.Contains(bodyStr, marker)
}

func swapMarkerInRequestHeadersAndQuery(req *http.Request, marker, realSecret string) {
	if req.URL != nil {
		if strings.Contains(req.URL.RawQuery, marker) {
			req.URL.RawQuery = strings.ReplaceAll(req.URL.RawQuery, marker, url.QueryEscape(realSecret))
		}
		if strings.Contains(req.URL.Path, marker) {
			req.URL.Path = strings.ReplaceAll(req.URL.Path, marker, realSecret)
			req.URL.RawPath = ""
		}
	}
	for k, vals := range req.Header {
		for i, v := range vals {
			if strings.Contains(v, marker) {
				vals[i] = strings.ReplaceAll(v, marker, realSecret)
			} else if dec, ok := tryDecodeBasicAuth(v); ok && strings.Contains(dec, marker) {
				swapped := strings.ReplaceAll(dec, marker, realSecret)
				vals[i] = "Basic " + base64.StdEncoding.EncodeToString([]byte(swapped))
			}
		}
		req.Header[k] = vals
	}
}

func (m *Manager) resolveTokenSecret(ctx context.Context, lease *syntheticLease) (string, error) {
	cacheKey := lease.BindingID + "@" + lease.WorkspacePath
	now := time.Now().UTC()

	m.mu.RLock()
	if c, ok := m.cache[cacheKey]; ok && now.Before(c.expiresAt) && c.value != "" {
		m.mu.RUnlock()
		return c.value, nil
	}
	spec := m.specs[lease.BindingID]
	m.mu.RUnlock()

	var secret string
	ttl := time.Duration(spec.TTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}

	switch lease.Provider {
	case "gh":
		if m.resolvers.ResolveGH != nil {
			tok, customTTL, err := m.resolvers.ResolveGH(ctx, lease.Profile)
			if err != nil {
				return "", err
			}
			secret = tok
			if customTTL > 0 {
				ttl = customTTL
			}
		} else {
			out, err := exec.CommandContext(ctx, resolveHostCLIBinary("gh"), "auth", "token").Output()
			if err != nil {
				return "", fmt.Errorf("gh auth token failed: %w", err)
			}
			secret = strings.TrimSpace(string(out))
		}

	case "gcloud":
		if m.resolvers.ResolveGCloud != nil {
			tok, _, _, customTTL, err := m.resolvers.ResolveGCloud(ctx, lease.Profile)
			if err != nil {
				return "", err
			}
			secret = tok
			if customTTL > 0 {
				ttl = customTTL
			}
		} else {
			args := []string{"auth", "print-access-token"}
			if lease.Profile != "" && lease.Profile != "default" {
				args = append(args, "--configuration="+lease.Profile)
			}
			out, err := exec.CommandContext(ctx, resolveHostCLIBinary("gcloud"), args...).Output()
			if err != nil {
				return "", fmt.Errorf("gcloud auth print-access-token failed: %w", err)
			}
			secret = strings.TrimSpace(string(out))
		}

	case "dotenv":
		fileRel := firstNonEmptyStr(lease.DotenvFile, spec.DotenvFile, ".env")
		keyName := firstNonEmptyStr(lease.EnvVar, lease.Profile)
		val, err := readDotenvKeyFromHost(lease.WorkspacePath, fileRel, keyName)
		if err != nil {
			return "", err
		}
		secret = val
		ttl = 5 * time.Second // short TTL so host .env edits take effect rapidly

	case "command":
		argv := spec.CommandArgv
		if len(argv) == 0 {
			return "", fmt.Errorf("command credential provider %q has no command_argv in credentials.yaml", lease.BindingID)
		}
		if m.resolvers.ResolveCommand != nil {
			val, customTTL, err := m.resolvers.ResolveCommand(ctx, argv, lease.WorkspacePath)
			if err != nil {
				return "", err
			}
			secret = val
			if customTTL > 0 {
				ttl = customTTL
			}
		} else {
			cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
			if lease.WorkspacePath != "" {
				cmd.Dir = lease.WorkspacePath
			}
			out, err := cmd.Output()
			if err != nil {
				return "", fmt.Errorf("credential command %v failed: %w", argv, err)
			}
			secret = strings.TrimSpace(string(out))
		}

	default:
		return "", fmt.Errorf("unsupported token provider %q", lease.Provider)
	}

	if secret == "" {
		return "", fmt.Errorf("resolved empty secret for %s", lease.BindingID)
	}

	m.mu.Lock()
	m.cache[cacheKey] = cachedSecret{
		value:     secret,
		expiresAt: now.Add(ttl),
	}
	m.mu.Unlock()
	return secret, nil
}

func (m *Manager) resolveAWSCredentials(ctx context.Context, lease *syntheticLease) (AWSCredentials, error) {
	cacheKey := "aws:" + lease.Profile
	now := time.Now().UTC()

	m.mu.RLock()
	if c, ok := m.cache[cacheKey]; ok && now.Before(c.expiresAt) && c.aws.AccessKeyID != "" {
		m.mu.RUnlock()
		return c.aws, nil
	}
	spec := m.specs[lease.BindingID]
	m.mu.RUnlock()

	var creds AWSCredentials
	if m.resolvers.ResolveAWS != nil {
		c, err := m.resolvers.ResolveAWS(ctx, lease.Profile, lease.AWSRegion)
		if err != nil {
			return AWSCredentials{}, err
		}
		creds = c
	} else {
		args := []string{"configure", "export-credentials", "--format", "process"}
		if lease.Profile != "" {
			args = append(args, "--profile", lease.Profile)
		}
		out, err := exec.CommandContext(ctx, resolveHostCLIBinary("aws"), args...).Output()
		if err != nil {
			return AWSCredentials{}, fmt.Errorf("aws configure export-credentials failed: %w", err)
		}
		var raw struct {
			AccessKeyId     string `json:"AccessKeyId"`
			SecretAccessKey string `json:"SecretAccessKey"`
			SessionToken    string `json:"SessionToken"`
			Expiration      string `json:"Expiration"`
		}
		if err := json.Unmarshal(out, &raw); err != nil {
			return AWSCredentials{}, fmt.Errorf("parse aws export-credentials JSON: %w", err)
		}
		creds = AWSCredentials{
			AccessKeyID:     raw.AccessKeyId,
			SecretAccessKey: raw.SecretAccessKey,
			SessionToken:    raw.SessionToken,
			Region:          firstNonEmptyStr(spec.Region, lease.AWSRegion, "us-east-1"),
		}
		if raw.Expiration != "" {
			if exp, err := time.Parse(time.RFC3339, raw.Expiration); err == nil {
				creds.ExpiresAt = exp
			}
		}
	}

	exp := now.Add(5 * time.Minute)
	if !creds.ExpiresAt.IsZero() {
		candidate := creds.ExpiresAt.Add(-60 * time.Second)
		if candidate.After(now) {
			exp = candidate
		}
	}

	m.mu.Lock()
	m.cache[cacheKey] = cachedSecret{
		aws:       creds,
		expiresAt: exp,
	}
	m.mu.Unlock()
	return creds, nil
}

type hostGCloudMeta struct {
	ActiveConfig  string
	ProjectID     string
	Account       string
	ComputeRegion string
	ComputeZone   string
	RunRegion     string
	RunPlatform   string
}

// readHostGCloudNonSecretMetadata extracts ONLY non-secret configuration properties
// (project, account, region, zone) from the host's ~/.config/gcloud/configurations/config_<name>,
// never touching credentials.db, access_tokens.db, legacy_credentials, or ADC secrets.
func readHostGCloudNonSecretMetadata(requestedProfile string) hostGCloudMeta {
	var meta hostGCloudMeta
	meta.ActiveConfig = "default"

	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		if requestedProfile != "" && requestedProfile != "default" {
			meta.ActiveConfig = requestedProfile
		}
		return meta
	}
	hostDir := filepath.Join(home, ".config", "gcloud")

	if requestedProfile != "" && requestedProfile != "default" {
		meta.ActiveConfig = requestedProfile
	} else if rawAct, err := os.ReadFile(filepath.Join(hostDir, "active_config")); err == nil {
		if act := strings.TrimSpace(string(rawAct)); act != "" && !strings.ContainsAny(act, "/\\") {
			meta.ActiveConfig = act
		}
	}

	parseSafeINI := func(filePath string) {
		raw, err := os.ReadFile(filePath)
		if err != nil {
			return
		}
		section := ""
		for _, rawLine := range strings.Split(string(raw), "\n") {
			line := strings.TrimSpace(rawLine)
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
				continue
			}
			if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
				section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
				continue
			}
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			key := strings.ToLower(strings.TrimSpace(k))
			val := strings.TrimSpace(v)
			if val == "" {
				continue
			}
			switch section {
			case "core":
				switch key {
				case "project":
					meta.ProjectID = val
				case "account":
					meta.Account = val
				}
			case "compute":
				switch key {
				case "region":
					meta.ComputeRegion = val
				case "zone":
					meta.ComputeZone = val
				}
			case "run":
				switch key {
				case "region":
					meta.RunRegion = val
				case "platform":
					meta.RunPlatform = val
				}
			}
		}
	}

	parseSafeINI(filepath.Join(hostDir, "properties"))
	parseSafeINI(filepath.Join(hostDir, "configurations", "config_"+meta.ActiveConfig))
	return meta
}

func writeGCloudShim(gcloudDir, adcPath string, lease *syntheticLease, spec ProviderSpec, resolverProj, resolverAcct string) (string, string, error) {
	if err := os.MkdirAll(gcloudDir, 0o700); err != nil {
		return "", "", err
	}
	hostMeta := readHostGCloudNonSecretMetadata(lease.Profile)
	projID := firstNonEmptyStr(spec.ProjectID, resolverProj, hostMeta.ProjectID)
	acct := ""
	if !spec.ExcludeAccount {
		acct = firstNonEmptyStr(spec.Account, resolverAcct, hostMeta.Account)
	}
	activeCfg := firstNonEmptyStr(hostMeta.ActiveConfig, "default")

	var b strings.Builder
	b.WriteString("[core]\n")
	b.WriteString("disable_usage_reporting = True\n")
	if projID != "" {
		fmt.Fprintf(&b, "project = %s\n", projID)
	}
	if acct != "" {
		fmt.Fprintf(&b, "account = %s\n", acct)
	}
	if hostMeta.ComputeRegion != "" || hostMeta.ComputeZone != "" {
		b.WriteString("\n[compute]\n")
		if hostMeta.ComputeRegion != "" {
			fmt.Fprintf(&b, "region = %s\n", hostMeta.ComputeRegion)
		}
		if hostMeta.ComputeZone != "" {
			fmt.Fprintf(&b, "zone = %s\n", hostMeta.ComputeZone)
		}
	}
	if hostMeta.RunRegion != "" || hostMeta.RunPlatform != "" {
		b.WriteString("\n[run]\n")
		if hostMeta.RunRegion != "" {
			fmt.Fprintf(&b, "region = %s\n", hostMeta.RunRegion)
		}
		if hostMeta.RunPlatform != "" {
			fmt.Fprintf(&b, "platform = %s\n", hostMeta.RunPlatform)
		}
	}
	props := b.String()

	// Remove any legacy top-level properties file; gcloud uses named configurations.
	_ = os.Remove(filepath.Join(gcloudDir, "properties"))
	// IMPORTANT: gcloud's named_configs.py reads `active_config` WITHOUT stripping trailing newlines!
	// Writing a trailing "\n" causes gcloud to look for `config_default\n` and mark `default` inactive!
	if err := paths.WritePrivateFile(filepath.Join(gcloudDir, "active_config"), []byte(activeCfg)); err != nil {
		return "", "", err
	}
	cfgDir := filepath.Join(gcloudDir, "configurations")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		return "", "", err
	}
	if err := paths.WritePrivateFile(filepath.Join(cfgDir, "config_"+activeCfg), []byte(props)); err != nil {
		return "", "", err
	}
	if activeCfg != "default" {
		if err := paths.WritePrivateFile(filepath.Join(cfgDir, "config_default"), []byte(props)); err != nil {
			return "", "", err
		}
	}

	// Synthetic ADC JSON carrying non-secret project metadata + synthetic token (never real refresh_token!)
	adc := map[string]any{
		"type":          "authorized_user",
		"client_id":     "cagey-synthetic-client.apps.googleusercontent.com",
		"client_secret": "cagey-synthetic-nonsecret",
		"refresh_token": lease.PrimaryToken,
	}
	if projID != "" {
		adc["quota_project_id"] = projID
	}
	rawADC, _ := json.MarshalIndent(adc, "", "  ")
	if err := paths.WritePrivateFile(adcPath, append(rawADC, '\n')); err != nil {
		return "", "", err
	}
	return activeCfg, projID, nil
}

func writeAWSShim(awsDir, credFile, cfgFile string, lease *syntheticLease) error {
	if err := os.MkdirAll(awsDir, 0o700); err != nil {
		return err
	}
	credsINI := fmt.Sprintf(
		"[default]\naws_access_key_id = %s\naws_secret_access_key = %s\naws_session_token = %s\n\n[%s]\naws_access_key_id = %s\naws_secret_access_key = %s\naws_session_token = %s\n",
		lease.AWSKeyID, lease.AWSSecretKey, lease.AWSSessionTok,
		lease.Profile, lease.AWSKeyID, lease.AWSSecretKey, lease.AWSSessionTok,
	)
	if err := paths.WritePrivateFile(credFile, []byte(credsINI)); err != nil {
		return err
	}
	cfgINI := fmt.Sprintf("[default]\nregion = %s\n\n[profile %s]\nregion = %s\n", lease.AWSRegion, lease.Profile, lease.AWSRegion)
	return paths.WritePrivateFile(cfgFile, []byte(cfgINI))
}

func readDotenvKeyFromHost(workspacePath, relFile, wantKey string) (string, error) {
	if workspacePath == "" || wantKey == "" {
		return "", errors.New("workspacePath and key are required for dotenv provider")
	}
	cleanWS := paths.RealPathClean(workspacePath)
	fullPath := filepath.Join(cleanWS, filepath.Clean(relFile))
	if !strings.HasPrefix(fullPath, cleanWS+string(filepath.Separator)) && fullPath != cleanWS {
		return "", fmt.Errorf("dotenv file %q escapes workspace", relFile)
	}
	data, err := os.ReadFile(fullPath)
	if err != nil {
		return "", fmt.Errorf("read host dotenv %s: %w", relFile, err)
	}
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if strings.TrimSpace(k) != wantKey {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		} else if idx := strings.Index(v, " #"); idx >= 0 {
			v = strings.TrimSpace(v[:idx])
		}
		return v, nil
	}
	return "", fmt.Errorf("key %q not found in %s", wantKey, relFile)
}

func tryDecodeBasicAuth(hdrVal string) (string, bool) {
	trimmed := strings.TrimSpace(hdrVal)
	if len(trimmed) < 7 || !strings.EqualFold(trimmed[:6], "basic ") {
		return "", false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(trimmed[6:]))
	if err != nil || bytes.IndexByte(raw, 0) >= 0 {
		return "", false
	}
	return string(raw), true
}

func hostMatchesAny(patterns []string, host string) bool {
	for _, p := range patterns {
		if trust.MatchHostGlob(p, host) {
			return true
		}
	}
	return false
}

func randHex(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func randUpperAlnum(n int) (string, error) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	out := make([]byte, n)
	for i := range buf {
		out[i] = alphabet[int(buf[i])%len(alphabet)]
	}
	return string(out), nil
}

func sanitizeEnvSlug(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	res := strings.Trim(b.String(), "_")
	if res == "" {
		return "KEY"
	}
	if len(res) > 20 {
		res = res[:20]
	}
	return res
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func resolveHostCLIBinary(name string) string {
	if p, err := exec.LookPath(name); err == nil && p != "" {
		return p
	}
	home, _ := os.UserHomeDir()
	candidates := []string{
		filepath.Join("/opt/homebrew/bin", name),
		filepath.Join("/opt/homebrew/share/google-cloud-sdk/bin", name),
		filepath.Join("/usr/local/bin", name),
		filepath.Join("/usr/local/share/google-cloud-sdk/bin", name),
	}
	if home != "" {
		candidates = append(candidates,
			filepath.Join(home, "google-cloud-sdk", "bin", name),
			filepath.Join(home, ".local", "bin", name),
		)
	}
	for _, c := range candidates {
		if fi, err := os.Stat(c); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
			return c
		}
	}
	return name
}

// writeGHConfigShim projects a non-secret `$GH_CONFIG_DIR/config.yml` inside `sessionPublicDir`
// (preserving only `git_protocol: ssh|https` from `~/.config/gh/config.yml` and never touching `hosts.yml`)
// so `gh` CLI works out-of-the-box inside Seatbelt without hitting EPERM on `~/.config/gh`.
func writeGHConfigShim(sessionPublicDir string) string {
	if sessionPublicDir == "" {
		return ""
	}
	ghDir := filepath.Join(sessionPublicDir, "gh")
	if err := os.MkdirAll(ghDir, 0o700); err != nil {
		return ""
	}
	proto := "ssh"
	home, _ := os.UserHomeDir()
	var cfgCandidates []string
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		cfgCandidates = append(cfgCandidates, filepath.Join(xdg, "gh", "config.yml"))
	}
	if home != "" {
		cfgCandidates = append(cfgCandidates, filepath.Join(home, ".config", "gh", "config.yml"))
	}
	for _, p := range cfgCandidates {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(raw), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "git_protocol:") {
				val := strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "git_protocol:")), `"'`)
				if val == "https" || val == "ssh" {
					proto = val
				}
				break
			}
		}
		break
	}
	content := fmt.Sprintf("version: \"1\"\ngit_protocol: %s\nprompt: disabled\n", proto)
	if err := paths.WritePublicFile(filepath.Join(ghDir, "config.yml"), []byte(content)); err != nil {
		return ""
	}
	return ghDir
}
