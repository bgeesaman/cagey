//go:build darwin

package procinfo

import (
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"strings"
	"testing"
)

func TestParseProcArgs2ExtractsCageyEnv(t *testing.T) {
	var buf []byte
	argcBuf := make([]byte, 4)
	binary.LittleEndian.PutUint32(argcBuf, 2)
	buf = append(buf, argcBuf...)
	buf = append(buf, "/usr/bin/curl\x00\x00"...)
	buf = append(buf, "curl\x00https://api.github.com\x00"...)
	buf = append(buf, "CAGEY_SESSION_ID=conv-42\x00CAGEY_HARNESS=claude\x00CAGEY_TOOL_CALL_ID=tc-9\x00CAGEY_WORKSPACE=/tmp/ws\x00CAGEY_PROXY_TOKEN=00112233445566778899aabbccddeeff\x00"...)

	var info ClientProcessInfo
	parseProcArgs2(buf, &info)
	if info.CageySessionID != "conv-42" || info.CageyHarness != "claude" || info.CageyToolCallID != "tc-9" ||
		info.CageyWorkspace != "/tmp/ws" || info.CageyProxyToken != "00112233445566778899aabbccddeeff" {
		t.Fatalf("unexpected parsed info: %#v", info)
	}
	marshaled, err := json.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(marshaled), "00112233445566778899aabbccddeeff") {
		t.Fatalf("H-4 regression: CageyProxyToken must have json:\"-\" and never serialize: %s", string(marshaled))
	}
	if len(info.Argv) != 2 || info.Argv[0] != "curl" {
		t.Fatalf("unexpected argv: %#v", info.Argv)
	}
}

func TestDarwinResolverSelfLoopback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()

	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer client.Close()

	srvConn := <-accepted
	defer srvConn.Close()

	srcPort := uint16(client.LocalAddr().(*net.TCPAddr).Port)
	dstPort := uint16(ln.Addr().(*net.TCPAddr).Port)

	info, err := NewDefaultResolver().ResolveLoopbackClient(srcPort, dstPort)
	if err != nil {
		t.Fatalf("ResolveLoopbackClient: %v", err)
	}
	if info.PID != os.Getpid() {
		t.Fatalf("PID=%d, want %d", info.PID, os.Getpid())
	}
}
