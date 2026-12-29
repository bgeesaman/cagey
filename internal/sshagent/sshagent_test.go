package sshagent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bgeesaman/cagey/internal/approval"
	"github.com/bgeesaman/cagey/internal/ca"
	"github.com/bgeesaman/cagey/internal/ipc"
	"github.com/bgeesaman/cagey/internal/paths"
	"github.com/bgeesaman/cagey/internal/proxy"
	"github.com/bgeesaman/cagey/internal/store"
	"github.com/bgeesaman/cagey/internal/trust"
)

type mockEdKey struct {
	pub     ed25519.PublicKey
	priv    ed25519.PrivateKey
	blob    []byte
	pubLine string
	comment string
	fp      string
}

func generateMockEd25519Key(t *testing.T, comment string) mockEdKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	writeSSHString(&b, []byte("ssh-ed25519"))
	writeSSHString(&b, pub)
	blob := b.Bytes()
	pubLine := fmt.Sprintf("ssh-ed25519 %s %s", base64.StdEncoding.EncodeToString(blob), comment)
	return mockEdKey{
		pub:     pub,
		priv:    priv,
		blob:    blob,
		pubLine: pubLine,
		comment: comment,
		fp:      FingerprintSSHKeyBlob(blob),
	}
}

func startMockHostSSHAgent(t *testing.T, keys ...mockEdKey) (string, func()) {
	t.Helper()
	sockPath := filepath.Join(t.TempDir(), "host-agent.sock")
	ln, cleanup, err := ipc.BindUnixSocket(sockPath)
	if err != nil {
		t.Fatal(err)
	}
	byFP := make(map[string]mockEdKey, len(keys))
	for _, k := range keys {
		byFP[k.fp] = k
	}

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				for {
					mt, payload, err := readAgentFrame(conn)
					if err != nil {
						return
					}
					switch mt {
					case sshAgentcRequestIdentites:
						var ids []agentIdentity
						for _, k := range keys {
							ids = append(ids, agentIdentity{KeyBlob: k.blob, Comment: k.comment, Fingerprint: k.fp})
						}
						_ = writeAgentFrame(conn, sshAgentIdentitiesAnswer, encodeIdentitiesAnswer(ids))
					case sshAgentcSignRequest:
						kb, data, _, err := parseSignRequest(payload)
						if err != nil {
							_ = writeAgentFrame(conn, sshAgentFailure, nil)
							continue
						}
						k, ok := byFP[FingerprintSSHKeyBlob(kb)]
						if !ok {
							_ = writeAgentFrame(conn, sshAgentFailure, nil)
							continue
						}
						rawSig := ed25519.Sign(k.priv, data)
						var sigBlob bytes.Buffer
						writeSSHString(&sigBlob, []byte("ssh-ed25519"))
						writeSSHString(&sigBlob, rawSig)
						var resp bytes.Buffer
						writeSSHString(&resp, sigBlob.Bytes())
						_ = writeAgentFrame(conn, sshAgentSignResponse, resp.Bytes())
					default:
						_ = writeAgentFrame(conn, sshAgentFailure, nil)
					}
				}
			}(c)
		}
	}()
	return sockPath, cleanup
}

func TestM2FilteredSSHAgentSSHSigTapJackAndSSHProxy(t *testing.T) {
	repoKey := generateMockEd25519Key(t, "repo-signing-key")
	infraKey := generateMockEd25519Key(t, "prod-bastion-personal-key")

	hostSock, closeHostAgent := startMockHostSSHAgent(t, repoKey, infraKey)
	defer closeHostAgent()

	// Use a short base directory under /tmp so `ssh-agent.sock` is <100 bytes directly for external `ssh-keygen`!
	shortRoot, err := os.MkdirTemp("/tmp", "cgy-ssh-test-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(shortRoot)

	layout, err := paths.NewLayout(filepath.Join(shortRoot, "ch"))
	if err != nil {
		t.Fatal(err)
	}
	if err := layout.EnsureDirs(); err != nil {
		t.Fatal(err)
	}
	ws := filepath.Join(shortRoot, "repo")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}

	// Initialize git repo in ws and configure user.signingkey to repoKey ONLY!
	if out, err := exec.Command("git", "-C", ws, "init").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v (%s)", err, string(out))
	}
	pubFile := filepath.Join(shortRoot, "repo_signing.pub")
	if err := os.WriteFile(pubFile, []byte(repoKey.pubLine+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("git", "-C", ws, "config", "user.signingkey", pubFile).CombinedOutput(); err != nil {
		t.Fatalf("git config signingkey: %v (%s)", err, string(out))
	}

	st, err := store.Open(layout.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	trustEng, err := trust.NewEngine(trust.EngineOptions{
		Layout:             layout,
		DefaultProjectMode: trust.ProjectModeSteady,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer trustEng.Close()

	var hudMu sync.Mutex
	var pendingTaps []ipc.HardwareTapEvent
	var completedTaps []string

	// Mock remote SSH server for `cagey ssh-proxy` test
	mockRemoteSSH, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer mockRemoteSSH.Close()
	remoteReady := make(chan struct{})
	releaseRemote := make(chan struct{})
	go func() {
		for {
			c, err := mockRemoteSSH.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = conn.Write([]byte("SSH-2.0-MockGitHub\r\n"))
				select {
				case <-remoteReady:
				default:
					close(remoteReady)
				}
				<-releaseRemote
			}(c)
		}
	}()

	mgr := NewManager(Options{
		Layout:       layout,
		Trust:        trustEng,
		Approval:     approval.NewManager(trustEng, 0, approval.EventCallbacks{}),
		Store:        st,
		HostAuthSock: hostSock,
		HUD: HUDCallbacks{
			OnTapPending: func(ev ipc.HardwareTapEvent) {
				hudMu.Lock()
				pendingTaps = append(pendingTaps, ev)
				hudMu.Unlock()
			},
			OnTapCompleted: func(tapID string, allowed bool) {
				hudMu.Lock()
				completedTaps = append(completedTaps, tapID)
				hudMu.Unlock()
			},
		},
		DialSSHUpstream: func(ctx context.Context, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", mockRemoteSSH.Addr().String())
		},
	})
	defer mgr.Close()

	proxySock, err := mgr.EnsureSessionSocket("s1", "agy:conv:s1", "agy", ws)
	if err != nil {
		t.Fatalf("EnsureSessionSocket: %v", err)
	}

	// 1. REQUEST_IDENTITIES returns ONLY repoKey — infraKey is completely hidden!
	conn, err := ipc.DialUnixSocket(context.Background(), proxySock)
	if err != nil {
		t.Fatalf("dial proxySock: %v", err)
	}
	defer conn.Close()

	if err := writeAgentFrame(conn, sshAgentcRequestIdentites, nil); err != nil {
		t.Fatal(err)
	}
	rt, rp, err := readAgentFrame(conn)
	if err != nil || rt != sshAgentIdentitiesAnswer {
		t.Fatalf("REQUEST_IDENTITIES failed: type=%d err=%v", rt, err)
	}
	ids, err := parseIdentitiesAnswer(rp)
	if err != nil || len(ids) != 1 || ids[0].Fingerprint != repoKey.fp {
		t.Fatalf("expected strictly 1 filtered repoKey (%s), got %#v (err=%v)", repoKey.fp, ids, err)
	}

	// 2. ADD_IDENTITY (17) and REMOVE_ALL_IDENTITIES (19) deterministically fail with SSH_AGENT_FAILURE (5)!
	for _, mutOp := range []byte{17, 18, 19, 22} {
		if err := writeAgentFrame(conn, mutOp, []byte{0, 0, 0, 0}); err != nil {
			t.Fatal(err)
		}
		mt, _, err := readAgentFrame(conn)
		if err != nil || mt != sshAgentFailure {
			t.Fatalf("expected SSH_AGENT_FAILURE (5) for op %d, got %d (err=%v)", mutOp, mt, err)
		}
	}

	// 3. Real `/usr/bin/ssh-keygen -Y sign -U -f <pubFile> -n git` succeeds through the filtered proxy socket
	// AND verifies cleanly with `/usr/bin/ssh-keygen -Y verify`!
	msgFile := filepath.Join(shortRoot, "commit-payload.txt")
	if err := os.WriteFile(msgFile, []byte("tree deadbeef\nauthor Test\n\nsigned commit\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	signCmd := exec.Command("/usr/bin/ssh-keygen", "-Y", "sign", "-U", "-f", pubFile, "-n", "git", msgFile)
	signCmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+proxySock)
	if out, err := signCmd.CombinedOutput(); err != nil {
		t.Fatalf("real ssh-keygen -Y sign -n git failed: %v (%s)", err, string(out))
	}

	allowedSigners := filepath.Join(shortRoot, "allowed_signers")
	if err := os.WriteFile(allowedSigners, []byte("dev@example.com "+repoKey.pubLine+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	verifyCmd := exec.Command("/usr/bin/ssh-keygen", "-Y", "verify", "-f", allowedSigners, "-I", "dev@example.com", "-n", "git", "-s", msgFile+".sig")
	verifyCmd.Stdin = strings.NewReader("tree deadbeef\nauthor Test\n\nsigned commit\n")
	if out, err := verifyCmd.CombinedOutput(); err != nil {
		t.Fatalf("real ssh-keygen -Y verify failed: %v (%s)", err, string(out))
	}

	hudMu.Lock()
	if len(pendingTaps) != 1 || pendingTaps[0].Kind != "git-sign" || len(completedTaps) != 1 {
		t.Fatalf("expected 1 HUD hardware_tap_pending/completed pair, got pending=%#v completed=%#v", pendingTaps, completedTaps)
	}
	hudMu.Unlock()

	// 4. Tap-Jacking Prevention: non-SSHSIG SSH transport auth challenge WITHOUT active ssh-proxy tunnel is REJECTED!
	var authSignPayload bytes.Buffer
	writeSSHString(&authSignPayload, repoKey.blob)
	writeSSHString(&authSignPayload, []byte("raw-ssh-userauth-session-challenge-bytes"))
	authSignPayload.Write([]byte{0, 0, 0, 0})

	if err := writeAgentFrame(conn, sshAgentcSignRequest, authSignPayload.Bytes()); err != nil {
		t.Fatal(err)
	}
	mt, _, err := readAgentFrame(conn)
	if err != nil || mt != sshAgentFailure {
		t.Fatalf("expected unapproved SSH auth sign to be rejected (tap-jack block), got type=%d err=%v", mt, err)
	}

	// 5. `cagey ssh-proxy`: blocked before allowlist, allowed once `github.com:22` is added to project SSH trust,
	// AND while the tunnel is open, SSH transport auth SIGN_REQUEST succeeds!
	auth, err := ca.Ensure(layout)
	if err != nil {
		t.Fatal(err)
	}
	cfg := paths.DefaultConfig()
	cfg.Address = "127.0.0.1:0"
	proxySrv, err := proxy.NewServer(proxy.Options{
		Config:       cfg,
		Authority:    auth,
		Trust:        trustEng,
		Approval:     approval.NewManager(trustEng, 0, approval.EventCallbacks{}),
		Store:        st,
		OnSSHConnect: mgr.HandleSSHConnect,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := proxySrv.Start(); err != nil {
		t.Fatal(err)
	}
	defer proxySrv.Close()

	// Unlisted ssh-proxy fails with 403
	err = RunSSHProxy(ProxyTunnelOptions{
		ProxyAddr: proxySrv.Addr(),
		SessionID: "s1",
		Harness:   "agy",
		Workspace: ws,
		Host:      "github.com",
		Port:      22,
		Stdin:     strings.NewReader(""),
		Stdout:    io.Discard,
	})
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected unlisted ssh-proxy to fail with 403, got: %v", err)
	}

	// Grant github.com:22 to project
	if _, err := trustEng.AddProjectSSHHost(ws, "github.com", 22, "git fetch origin"); err != nil {
		t.Fatal(err)
	}

	prIn, pwIn := io.Pipe()
	var tunnelOut bytes.Buffer
	tunnelDone := make(chan error, 1)
	go func() {
		tunnelDone <- RunSSHProxy(ProxyTunnelOptions{
			ProxyAddr: proxySrv.Addr(),
			SessionID: "s1",
			Harness:   "agy",
			Workspace: ws,
			Host:      "github.com",
			Port:      22,
			Stdin:     prIn,
			Stdout:    &tunnelOut,
		})
	}()

	select {
	case <-remoteReady:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for approved ssh-proxy tunnel")
	}

	// While the approved ssh-proxy tunnel is open, SSH transport auth SIGN_REQUEST succeeds!
	if err := writeAgentFrame(conn, sshAgentcSignRequest, authSignPayload.Bytes()); err != nil {
		t.Fatal(err)
	}
	mt2, _, err := readAgentFrame(conn)
	if err != nil || mt2 != sshAgentSignResponse {
		t.Fatalf("expected SSH auth sign to succeed while approved ssh-proxy tunnel is active, got type=%d err=%v", mt2, err)
	}

	_ = pwIn.Close()
	close(releaseRemote)
	if tErr := <-tunnelDone; tErr != nil {
		t.Fatalf("RunSSHProxy returned error: %v", tErr)
	}
	if !strings.Contains(tunnelOut.String(), "SSH-2.0-MockGitHub") {
		t.Fatalf("unexpected tunnel output: %q", tunnelOut.String())
	}
}
