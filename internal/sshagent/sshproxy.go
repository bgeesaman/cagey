package sshagent

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type ProxyTunnelOptions struct {
	ProxyAddr  string // optional; defaults to HTTPS_PROXY / HTTP_PROXY / 127.0.0.1:11111
	SessionID  string
	Harness    string
	Workspace  string
	ProxyToken string // optional; defaults to CAGEY_PROXY_TOKEN env
	Host       string
	Port       int
	Stdin      io.Reader
	Stdout     io.Writer
	Stderr     io.Writer
}

// RunSSHProxy implements `cagey ssh-proxy --session <id> <host> <port>`, tunneling OpenSSH's
// `ProxyCommand` over `HTTP CONNECT` to `127.0.0.1:11111` with `X-Cagey-Proto: ssh`.
func RunSSHProxy(opts ProxyTunnelOptions) error {
	host := strings.TrimSpace(opts.Host)
	if host == "" || opts.Port <= 0 {
		return errors.New("usage: cagey ssh-proxy [--session <id>] [--harness <h>] <host> <port>")
	}
	proxyAddr := strings.TrimSpace(opts.ProxyAddr)
	if proxyAddr == "" {
		proxyAddr = resolveLoopbackProxyAddrFromEnv()
	}

	sessionID := strings.TrimSpace(opts.SessionID)
	if sessionID == "" {
		sessionID = strings.TrimSpace(os.Getenv("CAGEY_SESSION_ID"))
	}
	harness := strings.TrimSpace(opts.Harness)
	if harness == "" {
		harness = strings.TrimSpace(os.Getenv("CAGEY_HARNESS"))
	}
	workspace := strings.TrimSpace(opts.Workspace)
	if workspace == "" {
		workspace = strings.TrimSpace(os.Getenv("CAGEY_WORKSPACE"))
	}
	proxyToken := strings.TrimSpace(opts.ProxyToken)
	if proxyToken == "" {
		proxyToken = strings.TrimSpace(os.Getenv("CAGEY_PROXY_TOKEN"))
	}

	conn, err := net.DialTimeout("tcp", proxyAddr, 10*time.Second)
	if err != nil {
		return fmt.Errorf("connect cagey proxy %s: %w", proxyAddr, err)
	}
	defer conn.Close()

	target := net.JoinHostPort(host, strconv.Itoa(opts.Port))
	var reqBuf strings.Builder
	fmt.Fprintf(&reqBuf, "CONNECT %s HTTP/1.1\r\n", target)
	fmt.Fprintf(&reqBuf, "Host: %s\r\n", target)
	reqBuf.WriteString("X-Cagey-Proto: ssh\r\n")
	if proxyToken != "" {
		fmt.Fprintf(&reqBuf, "X-Cagey-Proxy-Token: %s\r\n", sanitizeHeader(proxyToken))
	}
	if sessionID != "" {
		fmt.Fprintf(&reqBuf, "X-Cagey-Session: %s\r\n", sanitizeHeader(sessionID))
	}
	if harness != "" {
		fmt.Fprintf(&reqBuf, "X-Cagey-Harness: %s\r\n", sanitizeHeader(harness))
	}
	if workspace != "" {
		fmt.Fprintf(&reqBuf, "X-Cagey-Workspace: %s\r\n", sanitizeHeader(workspace))
	}
	reqBuf.WriteString("\r\n")

	if _, err := io.WriteString(conn, reqBuf.String()); err != nil {
		return fmt.Errorf("send SSH CONNECT: %w", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return fmt.Errorf("read SSH CONNECT response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		return fmt.Errorf("cagey blocked SSH tunnel to %s (HTTP %d): %s", target, resp.StatusCode, strings.TrimSpace(string(body)))
	}

	stdin := opts.Stdin
	if stdin == nil {
		stdin = os.Stdin
	}
	stdout := opts.Stdout
	if stdout == nil {
		stdout = os.Stdout
	}

	if br.Buffered() > 0 {
		buf := make([]byte, br.Buffered())
		n, _ := br.Read(buf)
		if n > 0 {
			_, _ = stdout.Write(buf[:n])
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(conn, stdin)
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(stdout, conn)
	}()
	wg.Wait()
	return nil
}

func resolveLoopbackProxyAddrFromEnv() string {
	for _, k := range []string{"HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy"} {
		v := strings.TrimSpace(os.Getenv(k))
		if v == "" {
			continue
		}
		if !strings.Contains(v, "://") {
			v = "http://" + v
		}
		if u, err := url.Parse(v); err == nil && u.Host != "" {
			return u.Host
		}
	}
	return "127.0.0.1:11111"
}

func sanitizeHeader(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	return s
}
