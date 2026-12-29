package daemon

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/bgeesaman/cagey/internal/paths"
	"github.com/bgeesaman/cagey/internal/trust"
)

type sshTargetHost struct {
	Host string
	Port int
}

// projectKnownHosts filters `/etc/ssh/ssh_known_hosts*` and `<userHome>/.ssh/known_hosts*`
// down to entries matching this workspace's allowed SSH hosts and configured Git SSH remotes
// (supporting both plaintext/wildcard and OpenSSH `HashKnownHosts` `|1|salt|hmac` entries)
// and writes `<pubDir>/known_hosts`. It always creates the file (even if empty) so
// `-o UserKnownHostsFile=<pubDir>/known_hosts` inside Seatbelt never probes `~/.ssh/known_hosts`.
func projectKnownHosts(userHome, ws, pubDir string, prof trust.ProjectProfile) string {
	if pubDir == "" {
		return ""
	}
	if userHome == "" {
		userHome, _ = os.UserHomeDir()
	}
	targets := collectWorkspaceSSHTargets(ws, prof)

	var matched []string
	seenLines := make(map[string]struct{})
	if len(targets) > 0 {
		sources := []string{
			"/etc/ssh/ssh_known_hosts",
			"/etc/ssh/ssh_known_hosts2",
		}
		if userHome != "" {
			sources = append(sources,
				filepath.Join(userHome, ".ssh", "known_hosts"),
				filepath.Join(userHome, ".ssh", "known_hosts2"),
			)
		}
		for _, src := range sources {
			raw, err := os.ReadFile(src)
			if err != nil || len(raw) == 0 {
				continue
			}
			for _, line := range filterKnownHostsBytes(raw, targets) {
				if _, dup := seenLines[line]; !dup {
					seenLines[line] = struct{}{}
					matched = append(matched, line)
				}
			}
		}
	}

	var out strings.Builder
	for _, line := range matched {
		out.WriteString(line)
		out.WriteByte('\n')
	}
	dst := filepath.Join(pubDir, "known_hosts")
	if err := paths.WritePublicFile(dst, []byte(out.String())); err != nil {
		return ""
	}
	return dst
}

func collectWorkspaceSSHTargets(ws string, prof trust.ProjectProfile) []sshTargetHost {
	var out []sshTargetHost
	seen := make(map[string]struct{})
	add := func(host string, port int) {
		h := strings.ToLower(strings.TrimSpace(host))
		h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
		if h == "" || strings.ContainsAny(h, " \t\r\n") {
			return
		}
		if port <= 0 {
			port = 22
		}
		key := fmt.Sprintf("%s:%d", h, port)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, sshTargetHost{Host: h, Port: port})
	}

	for _, g := range prof.SSHHosts {
		add(g.Host, g.Port)
	}
	for _, b := range prof.CredentialBindings {
		if strings.EqualFold(strings.TrimSpace(b.Provider), "ssh") {
			for _, h := range b.Hosts {
				add(h, 22)
			}
		}
	}
	if ws != "" {
		raw, err := exec.Command("git", "-C", ws, "config", "--get-regexp", `^remote\..*\.url$`).Output()
		if err == nil && len(raw) > 0 {
			for _, line := range strings.Split(string(raw), "\n") {
				fields := strings.Fields(line)
				if len(fields) < 2 {
					continue
				}
				if h, p, ok := parseGitSSHRemoteHost(fields[1]); ok {
					add(h, p)
				}
			}
		}
	}
	return out
}

func parseGitSSHRemoteHost(remoteURL string) (string, int, bool) {
	u := strings.TrimSpace(remoteURL)
	if u == "" {
		return "", 0, false
	}
	lower := strings.ToLower(u)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "file://") {
		return "", 0, false
	}
	if strings.HasPrefix(lower, "ssh://") || strings.HasPrefix(lower, "git+ssh://") {
		parsed, err := url.Parse(u)
		if err != nil || parsed.Hostname() == "" {
			return "", 0, false
		}
		port := 22
		if ps := parsed.Port(); ps != "" {
			if n, pErr := strconv.Atoi(ps); pErr == nil && n > 0 {
				port = n
			}
		}
		return parsed.Hostname(), port, true
	}
	// SCP-like syntax: [user@]host:path (must have ':' before any '/')
	colonIdx := strings.IndexByte(u, ':')
	if colonIdx <= 0 {
		return "", 0, false
	}
	slashIdx := strings.IndexByte(u, '/')
	if slashIdx >= 0 && slashIdx < colonIdx {
		return "", 0, false
	}
	hostPart := u[:colonIdx]
	if atIdx := strings.LastIndexByte(hostPart, '@'); atIdx >= 0 {
		hostPart = hostPart[atIdx+1:]
	}
	if hostPart == "" {
		return "", 0, false
	}
	return hostPart, 22, true
}

func filterKnownHostsBytes(raw []byte, targets []sshTargetHost) []string {
	if len(targets) == 0 {
		return nil
	}
	var out []string
	for _, rawLine := range strings.Split(string(raw), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.Contains(line, "PRIVATE KEY") {
			continue
		}
		fields := strings.Fields(line)
		idx := 0
		if idx < len(fields) && strings.HasPrefix(fields[idx], "@") {
			idx++
		}
		// Must have at least: <hostnames> <keytype> <base64-key>
		if len(fields)-idx < 3 {
			continue
		}
		hostField := fields[idx]
		keyType := fields[idx+1]
		if !isPlausibleSSHKeyType(keyType) {
			continue
		}
		for _, t := range targets {
			if knownHostFieldMatches(hostField, t) {
				out = append(out, line)
				break
			}
		}
	}
	return out
}

func isPlausibleSSHKeyType(kt string) bool {
	return strings.HasPrefix(kt, "ssh-") ||
		strings.HasPrefix(kt, "ecdsa-") ||
		strings.HasPrefix(kt, "sk-")
}

func knownHostFieldMatches(hostField string, target sshTargetHost) bool {
	// OpenSSH hashed host format: |1|<base64-salt>|<base64-hmac-sha1>
	if strings.HasPrefix(hostField, "|1|") {
		return matchHashedKnownHost(hostField, target)
	}

	matched := false
	for _, tok := range strings.Split(hostField, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		negated := strings.HasPrefix(tok, "!")
		if negated {
			tok = strings.TrimPrefix(tok, "!")
		}
		if matchPlainKnownHostToken(tok, target) {
			if negated {
				return false
			}
			matched = true
		}
	}
	return matched
}

func matchHashedKnownHost(token string, target sshTargetHost) bool {
	// Format: |1|<b64-salt>|<b64-mac>
	rest := strings.TrimPrefix(token, "|1|")
	saltB64, macB64, ok := strings.Cut(rest, "|")
	if !ok || saltB64 == "" || macB64 == "" {
		return false
	}
	salt, err := base64.StdEncoding.DecodeString(saltB64)
	if err != nil {
		return false
	}
	wantMAC, err := base64.StdEncoding.DecodeString(macB64)
	if err != nil {
		return false
	}
	candidates := []string{target.Host}
	if target.Port > 0 && target.Port != 22 {
		candidates = append(candidates, fmt.Sprintf("[%s]:%d", target.Host, target.Port))
	}
	for _, cand := range candidates {
		mac := hmac.New(sha1.New, salt)
		_, _ = mac.Write([]byte(cand))
		if hmac.Equal(mac.Sum(nil), wantMAC) {
			return true
		}
	}
	return false
}

func matchPlainKnownHostToken(tok string, target sshTargetHost) bool {
	tok = strings.ToLower(strings.TrimSpace(tok))
	patHost := tok
	patPort := 0
	if strings.HasPrefix(tok, "[") {
		if closeIdx := strings.IndexByte(tok, ']'); closeIdx > 1 {
			patHost = tok[1:closeIdx]
			rem := tok[closeIdx+1:]
			if strings.HasPrefix(rem, ":") {
				ps := strings.TrimPrefix(rem, ":")
				if ps != "*" {
					if n, err := strconv.Atoi(ps); err == nil {
						patPort = n
					}
				}
			}
		}
	}
	if patPort > 0 && target.Port > 0 && patPort != target.Port {
		return false
	}
	if patHost == target.Host {
		return true
	}
	if strings.ContainsAny(patHost, "*?") {
		ok, err := filepath.Match(patHost, target.Host)
		return err == nil && ok
	}
	return false
}
