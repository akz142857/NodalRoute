//go:build darwin && cgo

// NodalRoute addition, 2026-12-20. GPL-3.0-or-later.
// macOS can omit other processes from the TCP table. For an unprivileged
// mixed listener, verify a local client's connected socket via libproc.
package process

/*
#include <libproc.h>
#include <sys/proc_info.h>
#include <arpa/inet.h>
#include <unistd.h>

static int nr_connected(int pid, int fd, unsigned short source, unsigned short proxy) {
    struct socket_fdinfo socket;
    if (proc_pidfdinfo(pid, fd, PROC_PIDFDSOCKETINFO, &socket, sizeof socket) != sizeof socket ||
        socket.psi.soi_kind != SOCKINFO_TCP) return 0;
    struct tcp_sockinfo *tcp = &socket.psi.soi_proto.pri_tcp;
    struct in_sockinfo *info = &tcp->tcpsi_ini;
    return tcp->tcpsi_state == TSI_S_ESTABLISHED &&
           (info->insi_vflag & INI_IPV4) &&
           ntohs(info->insi_lport) == source && ntohs(info->insi_fport) == proxy &&
           ntohl(info->insi_laddr.ina_46.i46a_addr4.s_addr) == INADDR_LOOPBACK &&
           ntohl(info->insi_faddr.ina_46.i46a_addr4.s_addr) == INADDR_LOOPBACK;
}

static int nr_match(int pid, unsigned short source, unsigned short proxy, char *path, int capacity) {
    struct proc_bsdinfo owner;
    if (pid <= 1 || pid == getpid() ||
        proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &owner, sizeof owner) != sizeof owner ||
        owner.pbi_uid != geteuid()) return 0;
    struct proc_fdinfo fds[2048];
    int n = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, sizeof fds);
    for (int i = 0; i < n / (int)sizeof(*fds); ++i) {
        if (fds[i].proc_fdtype != PROX_FDTYPE_SOCKET ||
            !nr_connected(pid, fds[i].proc_fd, source, proxy)) continue;
        int len = proc_pidpath(pid, path, capacity);
        if (len > 0 && len < capacity && path[0] == '/' &&
            nr_connected(pid, fds[i].proc_fd, source, proxy)) return 1;
    }
    return 0;
}

// Hints only prioritize recently seen processes. Every hit must still prove
// ownership of the full four-tuple, including the proxy's current port.
static int nr_owner(unsigned short source, unsigned short proxy, int *recent, int count,
                    char *path, int capacity) {
    for (int i = 0; i < count; i++)
        if (nr_match(recent[i], source, proxy, path, capacity)) return recent[i];
    int pids[4096];
    int n = proc_listpids(PROC_UID_ONLY, geteuid(), pids, sizeof pids);
    for (int i = 0; i < n / (int)sizeof(int); i++) {
        int seen = 0;
        for (int j = 0; j < count; j++) if (recent[j] == pids[i]) seen = 1;
        if (!seen && nr_match(pids[i], source, proxy, path, capacity)) return pids[i];
    }
    return 0;
}
*/
import "C"

import (
	"github.com/sagernet/sing-box/adapter"
	"io"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"time"
)

func init() {
	if os.Geteuid() == 0 {
		return
	}
	// A dead desktop cannot run its shutdown handler. EOF on its private
	// pipe also wakes an idle proxy, without polling or signalling by PID.
	if os.Getenv("NODALROUTE_PARENT_PIPE") == "1" {
		os.Unsetenv("NODALROUTE_PARENT_PIPE")
		go func() {
			_, _ = io.Copy(io.Discard, os.Stdin)
			_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
			time.Sleep(3 * time.Second)
			os.Exit(1)
		}()
	}
	var mu sync.Mutex
	var recent [8]C.int
	loopback := netip.MustParseAddr("127.0.0.1")
	searchDarwinOwner = func(network string, source, destination netip.AddrPort) (*adapter.ConnectionOwner, error) {
		if network != "tcp" || source.Addr().Unmap() != loopback || source.Port() == 0 ||
			destination.Addr().Unmap() != loopback || destination.Port() == 0 {
			return FindDarwinConnectionOwner(network, source, destination)
		}
		// The accepted socket identifies the listener even after a port change.

		// Fresh sockets miss the standard snapshot and force a full TCP
		// table rebuild. Verify the live client first, including on the
		// first connection, so subsequent calls have a useful PID hint.
		mu.Lock()
		var path [C.PROC_PIDPATHINFO_MAXSIZE]C.char
		pid := C.nr_owner(C.ushort(source.Port()), C.ushort(destination.Port()), &recent[0], C.int(len(recent)), &path[0], C.int(len(path)))
		if pid == 0 {
			mu.Unlock()
			return FindDarwinConnectionOwner(network, source, destination)
		}
		i := 0
		for i < len(recent)-1 && recent[i] != pid {
			i++
		}
		copy(recent[1:i+1], recent[:i])
		recent[0] = pid
		mu.Unlock()
		return &adapter.ConnectionOwner{ProcessID: uint32(pid), UserId: int32(os.Geteuid()), ProcessPath: C.GoString(&path[0])}, nil
	}
}
