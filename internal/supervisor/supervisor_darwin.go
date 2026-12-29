//go:build darwin

package supervisor

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const cageyUIInfoPlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleDisplayName</key>
	<string>CageyUI</string>
	<key>CFBundleExecutable</key>
	<string>cagey-ui</string>
	<key>CFBundleIdentifier</key>
	<string>com.bgeesaman.cagey.ui</string>
	<key>CFBundleInfoDictionaryVersion</key>
	<string>6.0</string>
	<key>CFBundleName</key>
	<string>CageyUI</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>CFBundleShortVersionString</key>
	<string>1.0</string>
	<key>CFBundleVersion</key>
	<string>1</string>
	<key>LSMinimumSystemVersion</key>
	<string>14.0</string>
	<key>LSUIElement</key>
	<true/>
	<key>NSHighResolutionCapable</key>
	<true/>
</dict>
</plist>
`

// stageCageyUIAppBundle wraps the bare `cagey-ui` Mach-O executable inside a genuine macOS
// `<cageyHome>/public/CageyUI.app` bundle (`Contents/Info.plist` + `Contents/MacOS/cagey-ui`)
// so macOS WindowServer & CoreFoundation treat it as a proper UIElement bundle rather than
// an unbundled background daemon child (which can block mouse click delivery to floating windows).
func stageCageyUIAppBundle(cageyHome, srcBin string) (string, error) {
	if cageyHome == "" {
		return srcBin, nil
	}
	srcInfo, err := os.Stat(srcBin)
	if err != nil {
		return "", err
	}
	contentsDir := filepath.Join(cageyHome, "public", "CageyUI.app", "Contents")
	macOSDir := filepath.Join(contentsDir, "MacOS")
	if err := os.MkdirAll(macOSDir, 0o755); err != nil {
		return srcBin, nil
	}
	plistPath := filepath.Join(contentsDir, "Info.plist")
	_ = os.WriteFile(plistPath, []byte(cageyUIInfoPlist), 0o644)

	dstBin := filepath.Join(macOSDir, "cagey-ui")
	needCopy := true
	if dstInfo, err := os.Stat(dstBin); err == nil {
		if dstInfo.Size() == srcInfo.Size() && !srcInfo.ModTime().After(dstInfo.ModTime()) {
			needCopy = false
		}
	}
	if needCopy {
		in, err := os.Open(srcBin)
		if err != nil {
			return srcBin, nil
		}
		tmpDst := fmt.Sprintf("%s.tmp.%d", dstBin, os.Getpid())
		out, err := os.OpenFile(tmpDst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
		if err != nil {
			_ = in.Close()
			return srcBin, nil
		}
		_, cpErr := io.Copy(out, in)
		_ = in.Close()
		clErr := out.Close()
		if cpErr != nil || clErr != nil {
			_ = os.Remove(tmpDst)
			return srcBin, nil
		}
		_ = os.Chmod(tmpDst, 0o755)
		if err := os.Rename(tmpDst, dstBin); err != nil {
			_ = os.Remove(tmpDst)
			return srcBin, nil
		}
	}
	return dstBin, nil
}

type Options struct {
	CageyHome    string
	UIBinaryPath string
	CheckGUI     func() bool
	ExtraArgs    []string
}

type Supervisor struct {
	opts     Options
	checkGUI func() bool

	mu      sync.Mutex
	cmd     *exec.Cmd
	stopped bool
	stopCh  chan struct{}
	doneCh  chan struct{}
}

func New(opts Options) *Supervisor {
	chk := opts.CheckGUI
	if chk == nil {
		chk = HasActiveAquaSession
	}
	return &Supervisor{
		opts:     opts,
		checkGUI: chk,
		stopCh:   make(chan struct{}),
		doneCh:   make(chan struct{}),
	}
}

func HasActiveAquaSession() bool {
	if os.Getenv("CAGEY_DISABLE_UI") == "1" {
		return false
	}
	out, err := exec.Command("/bin/launchctl", "managername").Output()
	if err == nil && strings.TrimSpace(string(out)) == "Aqua" {
		return true
	}
	return false
}

func LocateUIBinary(explicit string) (string, error) {
	if explicit != "" {
		if st, err := os.Stat(explicit); err == nil && !st.IsDir() {
			return filepath.Abs(explicit)
		}
		return "", fmt.Errorf("explicit cagey-ui binary not found at %s", explicit)
	}
	if envBin := os.Getenv("CAGEY_UI_BIN"); envBin != "" {
		if st, err := os.Stat(envBin); err == nil && !st.IsDir() {
			return filepath.Abs(envBin)
		}
	}
	if selfExe, err := os.Executable(); err == nil {
		if resolved, err := filepath.EvalSymlinks(selfExe); err == nil {
			selfExe = resolved
		}
		selfDir := filepath.Dir(selfExe)
		for _, c := range []string{
			filepath.Join(selfDir, "cagey-ui"),
			filepath.Join(selfDir, "..", "libexec", "cagey-ui"),
		} {
			if st, err := os.Stat(c); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
				return filepath.Clean(c), nil
			}
		}
	}
	if p, err := exec.LookPath("cagey-ui"); err == nil {
		return p, nil
	}
	return "", fmt.Errorf("cagey-ui binary not found")
}

func (s *Supervisor) Start() {
	go s.loop()
}

func (s *Supervisor) loop() {
	defer close(s.doneCh)
	backoff := 500 * time.Millisecond
	const maxBackoff = 15 * time.Second

	for {
		select {
		case <-s.stopCh:
			return
		default:
		}

		if !s.checkGUI() {
			select {
			case <-s.stopCh:
				return
			case <-time.After(10 * time.Second):
				continue
			}
		}

		binPath, err := LocateUIBinary(s.opts.UIBinaryPath)
		if err != nil {
			select {
			case <-s.stopCh:
				return
			case <-time.After(10 * time.Second):
				continue
			}
		}

		launchBin := binPath
		if s.opts.CageyHome != "" && len(s.opts.ExtraArgs) == 0 {
			if bundledBin, bErr := stageCageyUIAppBundle(s.opts.CageyHome, binPath); bErr == nil && bundledBin != "" {
				launchBin = bundledBin
			}
		}

		s.mu.Lock()
		if s.stopped {
			s.mu.Unlock()
			return
		}
		cmd := exec.Command(launchBin, s.opts.ExtraArgs...)
		if s.opts.CageyHome != "" {
			cmd.Env = append(os.Environ(), "CAGEY_HOME="+s.opts.CageyHome)
		}
		if err := cmd.Start(); err != nil {
			s.mu.Unlock()
			select {
			case <-s.stopCh:
				return
			case <-time.After(backoff):
				backoff = minDuration(backoff*2, maxBackoff)
				continue
			}
		}
		s.cmd = cmd
		s.mu.Unlock()

		startedAt := time.Now()
		_ = cmd.Wait()

		s.mu.Lock()
		s.cmd = nil
		stopped := s.stopped
		s.mu.Unlock()
		if stopped {
			return
		}

		if time.Since(startedAt) > 10*time.Second {
			backoff = 500 * time.Millisecond
		}
		select {
		case <-s.stopCh:
			return
		case <-time.After(backoff):
			backoff = minDuration(backoff*2, maxBackoff)
		}
	}
}

func (s *Supervisor) Close() error {
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		<-s.doneCh
		return nil
	}
	s.stopped = true
	close(s.stopCh)
	proc := s.cmd
	s.mu.Unlock()

	if proc != nil && proc.Process != nil {
		_ = proc.Process.Signal(syscall.SIGTERM)
		select {
		case <-s.doneCh:
			return nil
		case <-time.After(2 * time.Second):
			_ = proc.Process.Kill()
		}
	}
	<-s.doneCh
	return nil
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}
