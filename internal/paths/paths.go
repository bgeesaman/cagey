package paths

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	EnvHome       = "CAGEY_HOME"
	EnvGeminiHome = "CAGEY_GEMINI_HOME"
	EnvAgyHome    = "CAGEY_AGY_HOME"
	EnvClaudeHome = "CAGEY_CLAUDE_HOME"
	EnvCodexHome  = "CAGEY_CODEX_HOME"
	EnvOmpHome    = "CAGEY_OMP_HOME"
	EnvPiHome     = "CAGEY_PI_HOME"
)

// Layout holds all resolved filesystem paths under CAGEY_HOME (§3.2).
type Layout struct {
	Root            string
	PublicDir       string
	PrivateDir      string
	CACertPath      string
	CABundlePath    string
	CAKeyPath       string
	ConfigPath      string
	RulesPath       string
	CredentialsPath string
	ProjectsDir     string
	ConvsDir        string
	DBPath          string
	DaemonPIDPath   string
	DaemonLockPath  string
	UISockPath      string
	AdminSockPath   string
}

// Resolve determines the Layout from CAGEY_HOME or ~/.config/cagey.
func Resolve() (*Layout, error) {
	root := strings.TrimSpace(os.Getenv(EnvHome))
	if root == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("resolve user home dir: %w", err)
		}
		root = filepath.Join(home, ".config", "cagey")
	}
	return NewLayout(root)
}

// NewLayout builds a Layout rooted at root.
func NewLayout(root string) (*Layout, error) {
	if strings.TrimSpace(root) == "" {
		return nil, errors.New("cagey root path cannot be empty")
	}
	abs := RealPathClean(root)
	pub := filepath.Join(abs, "public")
	priv := filepath.Join(abs, "private")
	return &Layout{
		Root:            abs,
		PublicDir:       pub,
		PrivateDir:      priv,
		CACertPath:      filepath.Join(pub, "rootCA.pem"),
		CABundlePath:    filepath.Join(pub, "ca-bundle.pem"),
		CAKeyPath:       filepath.Join(priv, "rootCA-key.pem"),
		ConfigPath:      filepath.Join(priv, "config.yaml"),
		RulesPath:       filepath.Join(priv, "rules.yaml"),
		CredentialsPath: filepath.Join(priv, "credentials.yaml"),
		ProjectsDir:     filepath.Join(priv, "projects"),
		ConvsDir:        filepath.Join(priv, "convs"),
		DBPath:          filepath.Join(priv, "traffic.db"),
		DaemonPIDPath:   filepath.Join(priv, "daemon.pid"),
		DaemonLockPath:  filepath.Join(priv, "daemon.start.lock"),
		UISockPath:      filepath.Join(priv, "ui.sock"),
		AdminSockPath:   filepath.Join(priv, "admin.sock"),
	}, nil
}

// EnsureDirs creates Root (0755), PublicDir (0755), PrivateDir (0700), ProjectsDir (0700),
// and ConvsDir (0711) and verifies ownership/mode bits.
func (l *Layout) EnsureDirs() error {
	for _, d := range []struct {
		path string
		mode os.FileMode
	}{
		{l.Root, 0o755},
		{l.PublicDir, 0o755},
		{l.PrivateDir, 0o700},
		{l.ProjectsDir, 0o700},
		{l.ConvsDir, 0o711},
	} {
		if err := os.MkdirAll(d.path, d.mode); err != nil {
			return fmt.Errorf("mkdir %s: %w", d.path, err)
		}
		if fi, stErr := os.Lstat(d.path); stErr != nil || fi.Mode().Perm() != d.mode {
			if err := os.Chmod(d.path, d.mode); err != nil {
				return fmt.Errorf("chmod %s: %w", d.path, err)
			}
		}
	}
	return l.VerifySecurity(true)
}

// SanitizeToken converts an arbitrary session ID or workspace basename into a safe filename slug.
func SanitizeToken(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "default"
	}
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		switch {
		case ch >= 'a' && ch <= 'z',
			ch >= 'A' && ch <= 'Z',
			ch >= '0' && ch <= '9',
			ch == '-', ch == '_', ch == '.':
			b.WriteByte(ch)
		default:
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-.")
	if out == "" {
		return "default"
	}
	if len(out) > 48 {
		sum := sha256.Sum256([]byte(raw))
		out = out[:36] + "-" + hex.EncodeToString(sum[:])[:8]
	}
	return out
}

// WorkspaceID computes the deterministic <slug>-<sha256_8> identifier and canonical path for workspacePath.
func WorkspaceID(workspacePath string) (id string, canonical string) {
	canonical = RealPathClean(workspacePath)
	if canonical == "" {
		canonical = "/"
	}
	base := strings.ToLower(filepath.Base(canonical))
	if base == "" || base == "." || base == "/" {
		base = "root"
	}
	slug := SanitizeToken(base)
	if len(slug) > 32 {
		slug = slug[:32]
	}
	sum := sha256.Sum256([]byte(canonical))
	hash8 := hex.EncodeToString(sum[:])[:8]
	return fmt.Sprintf("%s-%s", slug, hash8), canonical
}

// ProjectFilePath returns the YAML profile path, workspace ID, and canonical workspace path.
func (l *Layout) ProjectFilePath(workspacePath string) (filePath, workspaceID, canonical string) {
	id, canon := WorkspaceID(workspacePath)
	return filepath.Join(l.ProjectsDir, id+".yaml"), id, canon
}

// SessionDir returns private/convs/<safe-session-id>.
func (l *Layout) SessionDir(sessionID string) string {
	return filepath.Join(l.ConvsDir, SanitizeToken(sessionID))
}

// SessionSandboxPath returns private/convs/<safe-session-id>/sandbox.sb.
func (l *Layout) SessionSandboxPath(sessionID string) string {
	return filepath.Join(l.SessionDir(sessionID), "sandbox.sb")
}

// SessionPublicDir returns private/convs/<safe-session-id>/public.
func (l *Layout) SessionPublicDir(sessionID string) string {
	return filepath.Join(l.SessionDir(sessionID), "public")
}

// SessionSSHAgentSock returns private/convs/<safe-session-id>/public/ssh-agent.sock.
func (l *Layout) SessionSSHAgentSock(sessionID string) string {
	return filepath.Join(l.SessionPublicDir(sessionID), "ssh-agent.sock")
}

// SessionTmpDir returns an isolated /private/tmp/cagey-<uid>-<safe-session-id> directory.
func SessionTmpDir(sessionID string) string {
	baseTmp := RealPathClean("/tmp")
	return filepath.Join(baseTmp, fmt.Sprintf("cagey-%d-%s", os.Getuid(), SanitizeToken(sessionID)))
}

// EnsureSessionDirs creates the session directories with exact permissions (convs/<id> 0711, public/ 0700).
func (l *Layout) EnsureSessionDirs(sessionID string) (sessDir, pubDir, tmpDir string, err error) {
	if err := l.EnsureDirs(); err != nil {
		return "", "", "", err
	}
	sessDir = l.SessionDir(sessionID)
	pubDir = l.SessionPublicDir(sessionID)
	tmpDir = SessionTmpDir(sessionID)

	for _, d := range []struct {
		path string
		mode os.FileMode
	}{
		{sessDir, 0o711},
		{pubDir, 0o700},
		{filepath.Join(pubDir, "gcloud"), 0o700},
		{filepath.Join(pubDir, "aws"), 0o700},
		{tmpDir, 0o700},
	} {
		if err := os.MkdirAll(d.path, d.mode); err != nil {
			return "", "", "", fmt.Errorf("mkdir %s: %w", d.path, err)
		}
		if err := os.Chmod(d.path, d.mode); err != nil {
			return "", "", "", fmt.Errorf("chmod %s: %w", d.path, err)
		}
	}
	return sessDir, pubDir, tmpDir, nil
}

// VerifySecurity checks ownership and mode bits on private/ (0700), projects/ (0700), and private files (0600).
func (l *Layout) VerifySecurity(fix bool) error {
	uid := uint32(os.Getuid())

	checkMode := func(path string, expected os.FileMode, mask os.FileMode, mustExist bool) error {
		fi, err := os.Lstat(path)
		if err != nil {
			if os.IsNotExist(err) && !mustExist {
				return nil
			}
			return fmt.Errorf("stat %s: %w", path, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("security violation: %s must not be a symlink", path)
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			if st.Uid != uid {
				return fmt.Errorf("security violation: %s owned by uid %d, expected %d", path, st.Uid, uid)
			}
		}
		if fi.Mode().Perm()&mask != 0 {
			if !fix {
				return fmt.Errorf("security violation: %s has insecure permissions %04o (expected %04o)", path, fi.Mode().Perm(), expected)
			}
			if err := os.Chmod(path, expected); err != nil {
				return fmt.Errorf("fix permissions on %s: %w", path, err)
			}
			fi2, err := os.Lstat(path)
			if err != nil {
				return fmt.Errorf("re-stat %s: %w", path, err)
			}
			if fi2.Mode().Perm()&mask != 0 {
				return fmt.Errorf("security violation: %s still has insecure permissions %04o after chmod", path, fi2.Mode().Perm())
			}
		}
		return nil
	}

	if err := checkMode(l.PrivateDir, 0o700, 0o077, true); err != nil {
		return err
	}
	if err := checkMode(l.ProjectsDir, 0o700, 0o077, false); err != nil {
		return err
	}
	if err := checkMode(l.ConvsDir, 0o711, 0o066, false); err != nil {
		return err
	}
	for _, f := range []string{l.CAKeyPath, l.ConfigPath, l.RulesPath, l.CredentialsPath, l.DBPath} {
		if err := checkMode(f, 0o600, 0o077, false); err != nil {
			return err
		}
	}
	return nil
}

// WritePrivateFile writes data atomically with 0600 permissions.
func WritePrivateFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("mkdir parent %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename temp file to %s: %w", path, err)
	}
	cleanup = false
	return os.Chmod(path, 0o600)
}

// WritePublicFile writes data atomically with 0644 permissions.
func WritePublicFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("mkdir parent %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename temp file to %s: %w", path, err)
	}
	cleanup = false
	return os.Chmod(path, 0o644)
}

// RealPathClean resolves symlinks on path (or its closest existing ancestor) so
// macOS /var <-> /private/var and /tmp <-> /private/tmp compare reliably.
func RealPathClean(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			if p == "~" {
				p = home
			} else {
				p = filepath.Join(home, p[2:])
			}
		}
	}
	abs, err := filepath.Abs(p)
	if err == nil {
		p = abs
	}
	p = filepath.Clean(p)
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		return filepath.Clean(resolved)
	}
	cur := p
	var parts []string
	for {
		parent := filepath.Dir(cur)
		base := filepath.Base(cur)
		if parent == cur {
			break
		}
		parts = append([]string{base}, parts...)
		if resolvedParent, err := filepath.EvalSymlinks(parent); err == nil {
			elems := append([]string{resolvedParent}, parts...)
			return filepath.Clean(filepath.Join(elems...))
		}
		cur = parent
	}
	return p
}

// ResolveHarnessHome resolves a CLI harness config root honoring CAGEY_*_HOME overrides.
func ResolveHarnessHome(envVar, defaultSubdir string) (string, error) {
	if override := strings.TrimSpace(os.Getenv(envVar)); override != "" {
		return RealPathClean(override), nil
	}
	if envVar == EnvGeminiHome {
		if alt := strings.TrimSpace(os.Getenv(EnvAgyHome)); alt != "" {
			return RealPathClean(alt), nil
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return RealPathClean(filepath.Join(home, defaultSubdir)), nil
}
