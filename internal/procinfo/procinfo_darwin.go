//go:build darwin

package procinfo

/*
#include <libproc.h>
#include <sys/proc_info.h>
#include <sys/sysctl.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int cagey_pid_owns_tcp_socket(int pid, uint16_t src_port, uint16_t dst_port) {
	int buf_size = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
	if (buf_size <= 0) {
		return 0;
	}
	int alloc_size = buf_size + (int)(16 * sizeof(struct proc_fdinfo));
	struct proc_fdinfo *fds = (struct proc_fdinfo *)malloc((size_t)alloc_size);
	if (!fds) {
		return 0;
	}
	int actual = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, alloc_size);
	if (actual <= 0) {
		free(fds);
		return 0;
	}
	int count = actual / (int)sizeof(struct proc_fdinfo);
	int found = 0;
	for (int i = 0; i < count; i++) {
		if (fds[i].proc_fdtype != PROX_FDTYPE_SOCKET) {
			continue;
		}
		struct socket_fdinfo si;
		int n = proc_pidfdinfo(pid, fds[i].proc_fd, PROC_PIDFDSOCKETINFO, &si, (int)sizeof(si));
		if (n != (int)sizeof(si)) {
			continue;
		}
		if (si.psi.soi_kind != SOCKINFO_TCP) {
			continue;
		}
		uint16_t lport = ntohs((uint16_t)si.psi.soi_proto.pri_tcp.tcpsi_ini.insi_lport);
		uint16_t fport = ntohs((uint16_t)si.psi.soi_proto.pri_tcp.tcpsi_ini.insi_fport);
		if (lport == src_port && fport == dst_port) {
			found = 1;
			break;
		}
	}
	free(fds);
	return found;
}

static int cagey_resolve_loopback_owner(
	uint16_t src_port,
	uint16_t dst_port,
	int *out_pid,
	int *out_ppid,
	char *out_exe,
	size_t exe_cap,
	char *out_comm,
	size_t comm_cap,
	char *out_cwd,
	size_t cwd_cap
) {
	uid_t my_uid = getuid();
	pid_t my_pid = getpid();

	int est_bytes = proc_listpids(PROC_ALL_PIDS, 0, NULL, 0);
	if (est_bytes <= 0) {
		return -1;
	}
	int alloc_bytes = est_bytes + (int)(128 * sizeof(int));
	int *pids = (int *)malloc((size_t)alloc_bytes);
	if (!pids) {
		return -1;
	}
	int actual_bytes = proc_listpids(PROC_ALL_PIDS, 0, pids, alloc_bytes);
	if (actual_bytes <= 0) {
		free(pids);
		return -1;
	}
	int count = actual_bytes / (int)sizeof(int);
	int matched_pid = 0;
	struct proc_bsdinfo matched_bsd;
	memset(&matched_bsd, 0, sizeof(matched_bsd));

	for (int i = 0; i < count; i++) {
		int pid = pids[i];
		if (pid <= 0 || pid == (int)my_pid) {
			continue;
		}
		struct proc_bsdinfo bsd;
		int n = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bsd, (int)sizeof(bsd));
		if (n != (int)sizeof(bsd) || bsd.pbi_uid != my_uid) {
			continue;
		}
		if (cagey_pid_owns_tcp_socket(pid, src_port, dst_port)) {
			matched_pid = pid;
			matched_bsd = bsd;
			break;
		}
	}

	if (matched_pid == 0 && src_port != dst_port) {
		struct proc_bsdinfo bsd;
		int n = proc_pidinfo((int)my_pid, PROC_PIDTBSDINFO, 0, &bsd, (int)sizeof(bsd));
		if (n == (int)sizeof(bsd) && cagey_pid_owns_tcp_socket((int)my_pid, src_port, dst_port)) {
			matched_pid = (int)my_pid;
			matched_bsd = bsd;
		}
	}

	free(pids);

	if (matched_pid == 0) {
		return -2;
	}

	*out_pid = matched_pid;
	*out_ppid = (int)matched_bsd.pbi_ppid;
	if (comm_cap > 0) {
		strlcpy(out_comm, matched_bsd.pbi_name, comm_cap);
	}
	if (exe_cap > 0) {
		out_exe[0] = '\0';
		proc_pidpath(matched_pid, out_exe, (uint32_t)exe_cap);
	}
	if (cwd_cap > 0) {
		out_cwd[0] = '\0';
		struct proc_vnodepathinfo vpi;
		if (proc_pidinfo(matched_pid, PROC_PIDVNODEPATHINFO, 0, &vpi, (int)sizeof(vpi)) == (int)sizeof(vpi)) {
			strlcpy(out_cwd, vpi.pvi_cdir.vip_path, cwd_cap);
		}
	}
	return 0;
}

static char *cagey_get_procargs2(int pid, size_t *out_size) {
	int mib[3] = {CTL_KERN, KERN_PROCARGS2, pid};
	size_t size = 0;
	if (sysctl(mib, 3, NULL, &size, NULL, 0) != 0 || size == 0) {
		return NULL;
	}
	if (size > 1024 * 1024) {
		size = 1024 * 1024;
	}
	char *buf = (char *)malloc(size);
	if (!buf) {
		return NULL;
	}
	if (sysctl(mib, 3, buf, &size, NULL, 0) != 0) {
		free(buf);
		return NULL;
	}
	*out_size = size;
	return buf;
}
*/
import "C"

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"unsafe"
)

type DarwinResolver struct{}

func NewDefaultResolver() Resolver {
	return DarwinResolver{}
}

func (DarwinResolver) ResolveLoopbackClient(srcPort uint16, dstPort uint16) (*ClientProcessInfo, error) {
	if srcPort == 0 || dstPort == 0 {
		return nil, fmt.Errorf("invalid ports src=%d dst=%d", srcPort, dstPort)
	}

	var cPID, cPPID C.int
	exeBuf := make([]byte, C.PROC_PIDPATHINFO_MAXSIZE)
	commBuf := make([]byte, 64)
	cwdBuf := make([]byte, 1024)

	rc := C.cagey_resolve_loopback_owner(
		C.uint16_t(srcPort),
		C.uint16_t(dstPort),
		&cPID,
		&cPPID,
		(*C.char)(unsafe.Pointer(&exeBuf[0])),
		C.size_t(len(exeBuf)),
		(*C.char)(unsafe.Pointer(&commBuf[0])),
		C.size_t(len(commBuf)),
		(*C.char)(unsafe.Pointer(&cwdBuf[0])),
		C.size_t(len(cwdBuf)),
	)
	if rc != 0 {
		return nil, fmt.Errorf("socket owner not found for 127.0.0.1:%d -> :%d (rc=%d)", srcPort, dstPort, int(rc))
	}

	exePath := cStringFromSlice(exeBuf)
	comm := cStringFromSlice(commBuf)
	cwd := cStringFromSlice(cwdBuf)
	bin := filepath.Base(exePath)
	if bin == "" || bin == "." || bin == "/" {
		bin = comm
	}

	info := &ClientProcessInfo{
		PID:     int(cPID),
		PPID:    int(cPPID),
		ExePath: exePath,
		Binary:  bin,
		Cwd:     cwd,
	}

	var rawLen C.size_t
	rawPtr := C.cagey_get_procargs2(cPID, &rawLen)
	if rawPtr != nil {
		raw := C.GoBytes(unsafe.Pointer(rawPtr), C.int(rawLen))
		C.free(unsafe.Pointer(rawPtr))
		parseProcArgs2(raw, info)
	}

	return info, nil
}

// parseProcArgs2 parses Darwin KERN_PROCARGS2 buffer into info.Argv and extracts ONLY
// whitelisted CAGEY_* and ANTIGRAVITY_* attribution keys in memory.
func parseProcArgs2(buf []byte, info *ClientProcessInfo) {
	if len(buf) < 5 {
		return
	}
	argc := int(int32(binary.LittleEndian.Uint32(buf[:4])))
	if argc < 0 || argc > 16384 {
		return
	}
	pos := 4

	nulIdx := bytes.IndexByte(buf[pos:], 0)
	if nulIdx < 0 {
		return
	}
	pos += nulIdx
	for pos < len(buf) && buf[pos] == 0 {
		pos++
	}

	argv := make([]string, 0, minInt(argc, 128))
	for i := 0; i < argc && pos < len(buf); i++ {
		end := bytes.IndexByte(buf[pos:], 0)
		if end < 0 {
			argv = append(argv, string(buf[pos:]))
			pos = len(buf)
			break
		}
		argv = append(argv, string(buf[pos:pos+end]))
		pos += end + 1
	}
	info.Argv = argv

	for pos < len(buf) {
		for pos < len(buf) && buf[pos] == 0 {
			pos++
		}
		if pos >= len(buf) {
			break
		}
		end := bytes.IndexByte(buf[pos:], 0)
		var entry string
		if end < 0 {
			entry = string(buf[pos:])
			pos = len(buf)
		} else {
			entry = string(buf[pos : pos+end])
			pos += end + 1
		}
		if !strings.HasPrefix(entry, "CAGEY_") && !strings.HasPrefix(entry, "ANTIGRAVITY_") {
			continue
		}
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		switch k {
		case "CAGEY_SESSION_ID":
			info.CageySessionID = strings.TrimSpace(v)
		case "CAGEY_HARNESS":
			info.CageyHarness = strings.TrimSpace(v)
		case "CAGEY_TOOL_CALL_ID":
			info.CageyToolCallID = strings.TrimSpace(v)
		case "CAGEY_WORKSPACE":
			info.CageyWorkspace = strings.TrimSpace(v)
		case "CAGEY_PROXY_TOKEN":
			info.CageyProxyToken = strings.TrimSpace(v)
		case "ANTIGRAVITY_CONVERSATION_ID":
			info.AgyConversationID = strings.TrimSpace(v)
		case "ANTIGRAVITY_ROOT_CONVERSATION_ID":
			info.AgyRootConvID = strings.TrimSpace(v)
		case "ANTIGRAVITY_LS_ADDRESS":
			info.AgyLSAddress = strings.TrimSpace(v)
		case "ANTIGRAVITY_CSRF_TOKEN":
			info.AgyCSRFToken = strings.TrimSpace(v)
		case "ANTIGRAVITY_SOURCE_METADATA":
			info.AgyToolCallID = extractToolCallIDFromSourceMetadata(v)
		}
	}
}

func extractToolCallIDFromSourceMetadata(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return ""
	}
	if toolObj, ok := m["tool"].(map[string]any); ok {
		if tcObj, ok := toolObj["toolCall"].(map[string]any); ok {
			if id, ok := tcObj["id"].(string); ok && id != "" {
				return id
			}
		}
		if id, ok := toolObj["toolCallId"].(string); ok && id != "" {
			return id
		}
	}
	if tcObj, ok := m["toolCall"].(map[string]any); ok {
		if id, ok := tcObj["id"].(string); ok && id != "" {
			return id
		}
	}
	for _, k := range []string{"toolCallId", "tool_call_id", "id"} {
		if id, ok := m[k].(string); ok && id != "" {
			return id
		}
	}
	return ""
}

func cStringFromSlice(b []byte) string {
	if idx := bytes.IndexByte(b, 0); idx >= 0 {
		return string(b[:idx])
	}
	return string(b)
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
