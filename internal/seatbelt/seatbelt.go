package seatbelt

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/bgeesaman/cagey/internal/paths"
	"github.com/bgeesaman/cagey/internal/trust"
)

// CompileInput holds all inputs needed to compile a session's `sandbox.sb` Apple SBPL profile.
type CompileInput struct {
	SessionID         string
	Layout            *paths.Layout
	UserHome          string
	WorkspaceRoots    []string
	SessionTmpDir     string
	ProxyPort         int
	CageyBinaryPath   string
	Project           *trust.ProjectProfile
	BlockedLocalPorts []int
}

// Compile generates the Apple SBPL profile text for a single `cagey exec` session.
func Compile(in CompileInput) (string, error) {
	if in.Layout == nil {
		return "", fmt.Errorf("seatbelt.Compile requires Layout")
	}
	sessionID := strings.TrimSpace(in.SessionID)
	if sessionID == "" {
		sessionID = "default"
	}
	proxyPort := in.ProxyPort
	if proxyPort <= 0 {
		proxyPort = 11111
	}
	userHome := in.UserHome
	if userHome == "" {
		userHome, _ = os.UserHomeDir()
	}
	userHome = paths.RealPathClean(userHome)

	sessDir := in.Layout.SessionDir(sessionID)
	sessPubDir := in.Layout.SessionPublicDir(sessionID)
	sshSock := in.Layout.SessionSSHAgentSock(sessionID)
	tmpDir := in.SessionTmpDir
	if tmpDir == "" {
		tmpDir = paths.SessionTmpDir(sessionID)
	}
	tmpDir = paths.RealPathClean(tmpDir)

	var wsRoots []string
	for _, ws := range in.WorkspaceRoots {
		c := paths.RealPathClean(ws)
		if c != "" {
			wsRoots = append(wsRoots, c)
		}
	}

	var b strings.Builder
	b.WriteString(";; cagey auto-generated Seatbelt profile — DO NOT EDIT\n")
	fmt.Fprintf(&b, ";; session: %s\n", sanitizeComment(sessionID))
	b.WriteString("(version 1)\n")
	b.WriteString("(deny default)\n")
	b.WriteString("(import \"system.sb\")\n\n")

	// 1. Core Darwin process, dyld, sysctl, pty, and IPC essentials
	b.WriteString(";; Core Darwin execution & runtime primitives\n")
	b.WriteString("(allow process-fork)\n")
	b.WriteString("(allow process-exec)\n")
	b.WriteString("(allow file-map-executable)\n")
	b.WriteString("(allow process-info* (target self))\n")
	b.WriteString("(allow process-info* (target same-sandbox))\n")
	b.WriteString("(allow signal (target self))\n")
	b.WriteString("(allow signal (target same-sandbox))\n")
	b.WriteString("(allow sysctl-read)\n")
	b.WriteString("(allow user-preference-read)\n")
	b.WriteString("(allow ipc-posix-shm-read*)\n")
	b.WriteString("(allow ipc-posix-shm-write-data (ipc-posix-name \"apple.shm.notification_center\"))\n")
	b.WriteString("(allow pseudo-tty)\n")
	b.WriteString("(allow file-ioctl)\n")
	b.WriteString("(allow mach-lookup)\n")
	b.WriteString("(deny mach-lookup (global-name \"com.apple.pasteboard.1\"))\n\n")

	roSubpaths := []string{
		"/System",
		"/usr/lib",
		"/usr/bin",
		"/usr/sbin",
		"/usr/share",
		"/usr/libexec",
		"/bin",
		"/sbin",
		"/Library/Apple",
		"/Library/Developer",
		"/Library/Preferences/Logging",
		"/Library/Frameworks",
		"/private/var/select",
		"/private/var/db/timezone",
		"/private/etc/ssl",
		"/private/etc/apache2",
		"/dev",
		"/opt/homebrew",
		"/usr/local",
		in.Layout.PublicDir,
	}

	// 2. Ancestor directory metadata (`stat` / `lstat` / `readlink` ONLY — never directory listing or file data!)
	var metaTargets []string
	metaTargets = append(metaTargets, "/", "/var", "/tmp", "/etc", "/opt", "/usr", "/Library", "/private", "/private/var", "/private/tmp", "/private/etc", "/Users")
	for _, sp := range roSubpaths {
		metaTargets = append(metaTargets, ancestorLiterals(sp)...)
	}
	for _, ws := range wsRoots {
		metaTargets = append(metaTargets, ancestorLiterals(ws)...)
	}
	metaTargets = append(metaTargets, ancestorLiterals(tmpDir)...)
	metaTargets = append(metaTargets, ancestorLiterals(in.Layout.PublicDir)...)
	metaTargets = append(metaTargets, ancestorLiterals(sessPubDir)...)
	if in.CageyBinaryPath != "" {
		metaTargets = append(metaTargets, ancestorLiterals(paths.RealPathClean(in.CageyBinaryPath))...)
	}
	if in.Project != nil {
		for _, m := range in.Project.FilesystemMounts {
			metaTargets = append(metaTargets, ancestorLiterals(paths.RealPathClean(m.Path))...)
		}
	}
	metaTargets = uniqueSortedStrings(metaTargets)
	b.WriteString(";; Ancestor path traversal metadata (stat/lstat only)\n")
	b.WriteString("(allow file-read-metadata\n")
	for _, lit := range metaTargets {
		fmt.Fprintf(&b, "  (literal %s)\n", sbplQuote(lit))
	}
	b.WriteString("  (literal \"/private/var/folders\")\n")
	b.WriteString("  (regex #\"^/private/var/folders/[^/]+$\")\n")
	b.WriteString("  (regex #\"^/private/var/folders/[^/]+/[^/]+$\")\n")
	b.WriteString("  (regex #\"^/private/var/folders/[^/]+/[^/]+/T$\")\n")
	b.WriteString(")\n\n")

	// 3. Baseline Read-Only macOS System & Package Manager Trees
	b.WriteString(";; Baseline read-only macOS system & package manager binaries\n")
	b.WriteString("(allow file-read*\n")
	for _, sp := range roSubpaths {
		fmt.Fprintf(&b, "  (subpath %s)\n", sbplQuote(sp))
	}
	roLiterals := []string{
		"/private/etc/resolv.conf",
		"/private/etc/hosts",
		"/private/etc/services",
		"/private/etc/protocols",
		"/private/etc/passwd",
		"/private/etc/group",
		"/private/etc/localtime",
		"/private/etc/gitconfig",
		"/private/var/run/resolv.conf",
	}
	if in.CageyBinaryPath != "" {
		roLiterals = append(roLiterals, paths.RealPathClean(in.CageyBinaryPath))
	}
	for _, lit := range uniqueSortedStrings(roLiterals) {
		fmt.Fprintf(&b, "  (literal %s)\n", sbplQuote(lit))
	}
	b.WriteString(")\n\n")

	// Safe character device writes (/dev/null, /dev/tty, etc.)
	b.WriteString(";; Character device writes\n")
	b.WriteString("(allow file-write*\n")
	for _, dev := range []string{"/dev/null", "/dev/zero", "/dev/random", "/dev/urandom", "/dev/tty", "/dev/dtracehelper"} {
		fmt.Fprintf(&b, "  (literal %s)\n", sbplQuote(dev))
	}
	b.WriteString("  (regex #\"^/dev/ttys[0-9]+$\")\n")
	b.WriteString("  (regex #\"^/dev/fd/[0-9]+$\")\n")
	b.WriteString(")\n\n")

	// 4. Baseline Read-Write Workspace(s), Isolated Session /tmp, and Session Public Dir
	b.WriteString(";; Baseline read-write workspace(s) and isolated session directories\n")
	b.WriteString("(allow file-read* file-write*\n")
	fmt.Fprintf(&b, "  (subpath %s)\n", sbplQuote(tmpDir))
	fmt.Fprintf(&b, "  (subpath %s)\n", sbplQuote(sessPubDir))
	b.WriteString("  (regex #\"^/private/var/folders/[^/]+/[^/]+/T/xcrun_db[^/]*$\")\n")
	for _, ws := range wsRoots {
		fmt.Fprintf(&b, "  (subpath %s)\n", sbplQuote(ws))
	}
	b.WriteString(")\n\n")

	// 5. Earned Per-Project Filesystem Mounts
	if in.Project != nil && len(in.Project.FilesystemMounts) > 0 {
		b.WriteString(";; Earned per-project filesystem mounts\n")
		for _, m := range in.Project.FilesystemMounts {
			mp := paths.RealPathClean(m.Path)
			if mp == "" {
				continue
			}
			if m.Mode == "read-write" {
				fmt.Fprintf(&b, "(allow file-read* file-write* (subpath %s))\n", sbplQuote(mp))
			} else {
				fmt.Fprintf(&b, "(allow file-read* (subpath %s))\n", sbplQuote(mp))
				if !isStrictAncestorOfAny(mp, wsRoots) {
					fmt.Fprintf(&b, "(deny file-write* (subpath %s))\n", sbplQuote(mp))
				}
			}
		}
		b.WriteString("\n")
	}

	// 6. Workspace `.env*` Kernel Protection (placed AFTER workspace & mount allows!)
	if len(wsRoots) > 0 {
		b.WriteString(";; Kernel-level workspace .env* protection (allows .env.example/.sample/.template)\n")
		for _, ws := range wsRoots {
			escWS := sbplRegexEscape(ws)
			fmt.Fprintf(&b, "(deny file-read* file-write* (regex #\"^%s/(.*/)?\\.env(\\..+)?$\"))\n", escWS)
		}
		for _, ws := range wsRoots {
			escWS := sbplRegexEscape(ws)
			fmt.Fprintf(&b, "(allow file-read* file-write* (regex #\"^%s/(.*/)?\\.env\\.(example|sample|template)$\"))\n", escWS)
		}
		if in.Project != nil {
			targetWS := wsRoots[0]
			if in.Project.WorkspacePath != "" {
				targetWS = paths.RealPathClean(in.Project.WorkspacePath)
			}
			for _, df := range in.Project.DotenvPolicy.DirectFiles {
				rel := strings.TrimPrefix(filepath.Clean(df.RelPath), "/")
				if rel == "" || strings.HasPrefix(rel, "..") {
					continue
				}
				full := filepath.Join(targetWS, rel)
				if df.Mode == "direct-read-write" {
					fmt.Fprintf(&b, "(allow file-read* file-write* (literal %s))\n", sbplQuote(full))
				} else if df.Mode == "direct-read" {
					fmt.Fprintf(&b, "(allow file-read* (literal %s))\n", sbplQuote(full))
				}
			}
		}
		b.WriteString("\n")
	}

	// 7. Permanent Crown-Jewel Hard-Denies (overrides everything, even if workspace == $HOME!)
	b.WriteString(";; Permanent crown-jewel hard-denies\n")
	b.WriteString("(deny file-read* file-write* process-exec*\n")
	for _, cj := range trust.CrownJewelPaths(userHome, in.Layout) {
		fmt.Fprintf(&b, "  (subpath %s)\n", sbplQuote(cj))
	}
	b.WriteString(")\n")
	// Re-open ONLY this session's `convs/<sessionID>/public` inside `CAGEY_HOME/private`
	fmt.Fprintf(&b, "(allow file-read-metadata (literal %s) (literal %s) (literal %s))\n",
		sbplQuote(in.Layout.PrivateDir),
		sbplQuote(in.Layout.ConvsDir),
		sbplQuote(sessDir),
	)
	fmt.Fprintf(&b, "(allow file-read* file-write* (subpath %s))\n", sbplQuote(sessPubDir))
	if rawCageyBin := strings.TrimSpace(in.CageyBinaryPath); rawCageyBin != "" {
		realCageyBin := paths.RealPathClean(rawCageyBin)
		if realCageyBin != "" && filepath.IsAbs(realCageyBin) {
			fmt.Fprintf(&b, "(deny file-write* (literal %s))\n", sbplQuote(realCageyBin))
		}
		if cleanCageyBin := filepath.Clean(rawCageyBin); filepath.IsAbs(cleanCageyBin) && cleanCageyBin != realCageyBin {
			fmt.Fprintf(&b, "(deny file-write* (literal %s))\n", sbplQuote(cleanCageyBin))
		}
	}
	b.WriteString("\n")

	// 8. Network & Localhost Policy
	b.WriteString(";; Network lockdown: only cagey loopback proxy + filtered ssh-agent.sock (+ earned localhost)\n")
	b.WriteString("(deny network*)\n")
	fmt.Fprintf(&b, "(allow network-outbound (remote tcp \"localhost:%d\"))\n", proxyPort)
	fmt.Fprintf(&b, "(allow network-outbound (remote unix-socket (literal %s)))\n", sbplQuote(sshSock))
	b.WriteString("(allow network-outbound (remote unix-socket (literal \"/private/var/run/mDNSResponder\")))\n")
	// Allow local AF_UNIX sockets inside session TMPDIR and workspace(s)
	fmt.Fprintf(&b, "(allow network-bind network-inbound network-outbound (local unix-socket (subpath %s)))\n", sbplQuote(tmpDir))
	fmt.Fprintf(&b, "(allow network-outbound (remote unix-socket (subpath %s)))\n", sbplQuote(tmpDir))
	for _, ws := range wsRoots {
		fmt.Fprintf(&b, "(allow network-bind network-inbound network-outbound (local unix-socket (subpath %s)))\n", sbplQuote(ws))
		fmt.Fprintf(&b, "(allow network-outbound (remote unix-socket (subpath %s)))\n", sbplQuote(ws))
	}

	if in.Project != nil && in.Project.Localhost != nil {
		lh := in.Project.Localhost
		switch lh.Mode {
		case "ephemeral-test":
			b.WriteString("(allow network-bind (local ip \"localhost:*\"))\n")
			b.WriteString("(allow network-inbound (local ip \"localhost:*\"))\n")
			b.WriteString("(allow network-outbound (remote ip \"localhost:*\"))\n")
		case "ports":
			for _, p := range lh.Ports {
				if p > 0 && p <= 65535 {
					fmt.Fprintf(&b, "(allow network-bind (local tcp \"localhost:%d\"))\n", p)
					fmt.Fprintf(&b, "(allow network-inbound (local tcp \"localhost:%d\"))\n", p)
					fmt.Fprintf(&b, "(allow network-outbound (remote tcp \"localhost:%d\"))\n", p)
				}
			}
		}
	}

	// Hard-deny sensitive host control ports even when localhost ephemeral-test is active!
	blockedPorts := map[int]struct{}{
		9222: {}, // Chrome DevTools
		2375: {}, // Docker unencrypted TCP
	}
	for _, p := range in.BlockedLocalPorts {
		if p > 0 && p <= 65535 {
			blockedPorts[p] = struct{}{}
		}
	}
	delete(blockedPorts, proxyPort)

	sortedBlocked := make([]int, 0, len(blockedPorts))
	for p := range blockedPorts {
		sortedBlocked = append(sortedBlocked, p)
	}
	sort.Ints(sortedBlocked)
	for _, p := range sortedBlocked {
		fmt.Fprintf(&b, "(deny network-outbound (remote tcp \"localhost:%d\"))\n", p)
		fmt.Fprintf(&b, "(deny network-bind (local tcp \"localhost:%d\"))\n", p)
	}

	return b.String(), nil
}

// CompileAndWrite compiles the session's `sandbox.sb` and writes it atomically (0600).
func CompileAndWrite(in CompileInput) (sbPath string, sessionTmpDir string, err error) {
	if in.Layout == nil {
		return "", "", fmt.Errorf("seatbelt.CompileAndWrite requires Layout")
	}
	_, _, tmpDir, err := in.Layout.EnsureSessionDirs(in.SessionID)
	if err != nil {
		return "", "", err
	}
	if in.SessionTmpDir == "" {
		in.SessionTmpDir = tmpDir
	}
	sbText, err := Compile(in)
	if err != nil {
		return "", "", err
	}
	sbPath = in.Layout.SessionSandboxPath(in.SessionID)
	if err := paths.WritePrivateFile(sbPath, []byte(sbText)); err != nil {
		return "", "", fmt.Errorf("write sandbox.sb: %w", err)
	}
	return sbPath, in.SessionTmpDir, nil
}

func isStrictAncestorOfAny(dir string, children []string) bool {
	prefix := strings.TrimRight(dir, "/") + "/"
	for _, c := range children {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

func ancestorLiterals(cleanPath string) []string {
	cleanPath = filepath.Clean(cleanPath)
	if cleanPath == "" || cleanPath == "." {
		return nil
	}
	var out []string
	cur := cleanPath
	for {
		out = append(out, cur)
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return out
}

func uniqueSortedStrings(in []string) []string {
	set := make(map[string]struct{}, len(in))
	for _, s := range in {
		if s != "" {
			set[s] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func sbplQuote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		default:
			b.WriteByte(s[i])
		}
	}
	b.WriteByte('"')
	return b.String()
}

func sbplRegexEscape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch ch {
		case '.', '+', '*', '?', '^', '$', '(', ')', '[', ']', '{', '}', '|', '\\':
			b.WriteByte('\\')
			b.WriteByte(ch)
		case '"':
			b.WriteString(`\"`)
		default:
			b.WriteByte(ch)
		}
	}
	return b.String()
}

func sanitizeComment(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	return s
}
