//go:build darwin

package ipc

/*
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/ucred.h>
#include <errno.h>

static int cagey_get_peer_uid(int fd, uid_t *out_uid) {
	struct xucred cred;
	socklen_t len = sizeof(cred);
	if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERCRED, &cred, &len) != 0) {
		return errno ? errno : -1;
	}
	if (cred.cr_version != XUCRED_VERSION) {
		return -2;
	}
	*out_uid = cred.cr_uid;
	return 0;
}
*/
import "C"

import "fmt"

func getSocketPeerUID(fd uintptr) (uint32, error) {
	var uid C.uid_t
	rc := C.cagey_get_peer_uid(C.int(fd), &uid)
	if rc != 0 {
		return 0, fmt.Errorf("getsockopt LOCAL_PEERCRED failed (rc=%d)", int(rc))
	}
	return uint32(uid), nil
}
