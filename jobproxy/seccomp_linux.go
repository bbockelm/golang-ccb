//go:build linux && (amd64 || arm64)

package jobproxy

import (
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// deniedSyscalls fail with EPERM in the child. It needs none of them: it
// accepts on the listener it was given and talks over the socket pair it was
// given. io_uring is denied because its operations are not filtered; the
// rest reach kernel facilities (namespaces, mounts, keys, BPF, perf,
// modules, handles, userfaultfd) the child has no use for.
var deniedSyscalls = []uint32{
	unix.SYS_SOCKET, unix.SYS_SOCKETPAIR, unix.SYS_CONNECT, unix.SYS_BIND,
	unix.SYS_SENDMMSG,
	unix.SYS_PTRACE, unix.SYS_PROCESS_VM_READV, unix.SYS_PROCESS_VM_WRITEV,
	unix.SYS_PIDFD_GETFD, unix.SYS_PIDFD_SEND_SIGNAL, unix.SYS_PROCESS_MADVISE,
	unix.SYS_TKILL, unix.SYS_RT_SIGQUEUEINFO, unix.SYS_RT_TGSIGQUEUEINFO,
	unix.SYS_IO_URING_SETUP, unix.SYS_IO_URING_ENTER, unix.SYS_IO_URING_REGISTER,
	unix.SYS_UNSHARE, unix.SYS_SETNS,
	unix.SYS_MOUNT, unix.SYS_UMOUNT2, unix.SYS_PIVOT_ROOT, unix.SYS_CHROOT,
	unix.SYS_FSOPEN, unix.SYS_FSCONFIG, unix.SYS_FSMOUNT, unix.SYS_FSPICK,
	unix.SYS_MOVE_MOUNT, unix.SYS_OPEN_TREE, unix.SYS_OPEN_TREE_ATTR, unix.SYS_MOUNT_SETATTR,
	unix.SYS_OPEN_BY_HANDLE_AT, unix.SYS_NAME_TO_HANDLE_AT,
	unix.SYS_KEYCTL, unix.SYS_ADD_KEY, unix.SYS_REQUEST_KEY,
	unix.SYS_BPF, unix.SYS_PERF_EVENT_OPEN, unix.SYS_USERFAULTFD,
	unix.SYS_KEXEC_LOAD, unix.SYS_KEXEC_FILE_LOAD,
	unix.SYS_INIT_MODULE, unix.SYS_FINIT_MODULE, unix.SYS_DELETE_MODULE,
}

// cloneNewFlags are clone's CLONE_NEW* flags (CLONE_NEWTIME is clone3's and
// unshare's only).
const cloneNewFlags = unix.CLONE_NEWNS | unix.CLONE_NEWCGROUP | unix.CLONE_NEWUTS | unix.CLONE_NEWIPC |
	unix.CLONE_NEWUSER | unix.CLONE_NEWPID | unix.CLONE_NEWNET

// Offsets in struct seccomp_data; arguments are 64 bits, the low word first
// on these little-endian architectures.
const (
	offNR   = 0
	offArch = 4
	offArgs = 16
)

func argLow(i uint32) uint32  { return offArgs + 8*i }
func argHigh(i uint32) uint32 { return offArgs + 8*i + 4 }

func bpfLoad(off uint32) unix.SockFilter {
	return unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: off}
}

func bpfJump(op uint16, k uint32, jt, jf uint8) unix.SockFilter {
	return unix.SockFilter{Code: unix.BPF_JMP | op | unix.BPF_K, K: k, Jt: jt, Jf: jf}
}

func bpfRet(k uint32) unix.SockFilter {
	return unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: k}
}

// on is the block that decides calls to nr: a jump past body for other
// calls, then body, which ends every path in a return.
func on(nr uint32, body ...unix.SockFilter) []unix.SockFilter {
	return append([]unix.SockFilter{bpfJump(unix.BPF_JEQ, nr, 0, uint8(len(body)))}, body...) //nolint:gosec // short blocks
}

// seccompFilter is the child's filter for a process with id pid:
//   - a call of another architecture's convention is refused;
//   - deniedSyscalls are refused;
//   - clone3 fails with ENOSYS, so callers fall back to clone, whose flags
//     a filter can read; clone with a CLONE_NEW* flag is refused;
//   - sendto with a destination address or MSG_FASTOPEN is refused, and
//     sendmsg with MSG_FASTOPEN;
//   - shutdown is allowed only for SHUT_WR: SHUT_RD on the listener would
//     return it to a state from which it can connect;
//   - setsockopt TCP_FASTOPEN_CONNECT is refused;
//   - kill and tgkill are allowed only for the process itself.
//
// sendmsg's address cannot be inspected by a filter (it is behind a
// pointer). Without a new socket, connect, MSG_FASTOPEN or a listener taken
// out of the listening state, the child has only its listener, its
// connected socket pair and accepted TCP connections, none of which can
// send to a new destination.
func seccompFilter(pid uint32) ([]unix.SockFilter, error) {
	var arch uint32
	switch runtime.GOARCH {
	case "amd64":
		arch = unix.AUDIT_ARCH_X86_64
	case "arm64":
		arch = unix.AUDIT_ARCH_AARCH64
	default:
		return nil, fmt.Errorf("no seccomp filter for %s", runtime.GOARCH)
	}
	deny := unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)
	allow := uint32(unix.SECCOMP_RET_ALLOW)
	f := []unix.SockFilter{
		bpfLoad(offArch),
		bpfJump(unix.BPF_JEQ, arch, 1, 0),
		bpfRet(deny),
		bpfLoad(offNR),
	}
	if runtime.GOARCH == "amd64" {
		// The x32 convention sets bit 30 of the number.
		f = append(f, bpfJump(unix.BPF_JGE, 0x40000000, 0, 1), bpfRet(deny))
	}
	for _, nr := range deniedSyscalls {
		f = append(f, bpfJump(unix.BPF_JEQ, nr, 0, 1), bpfRet(deny))
	}
	f = append(f, on(unix.SYS_CLONE3, bpfRet(unix.SECCOMP_RET_ERRNO|uint32(unix.ENOSYS)))...)
	// Every block below loads an argument and so ends in returns.
	// clone(flags, ...) on both architectures.
	f = append(f, on(unix.SYS_CLONE,
		bpfLoad(argLow(0)),
		bpfJump(unix.BPF_JSET, cloneNewFlags, 0, 1),
		bpfRet(deny),
		bpfRet(allow),
	)...)
	// sendto(fd, buf, len, flags, dest_addr, addrlen).
	f = append(f, on(unix.SYS_SENDTO,
		bpfLoad(argLow(4)),
		bpfJump(unix.BPF_JEQ, 0, 0, 5),
		bpfLoad(argHigh(4)),
		bpfJump(unix.BPF_JEQ, 0, 0, 3),
		bpfLoad(argLow(3)),
		bpfJump(unix.BPF_JSET, unix.MSG_FASTOPEN, 1, 0),
		bpfRet(allow),
		bpfRet(deny),
	)...)
	// sendmsg(fd, msg, flags).
	f = append(f, on(unix.SYS_SENDMSG,
		bpfLoad(argLow(2)),
		bpfJump(unix.BPF_JSET, unix.MSG_FASTOPEN, 0, 1),
		bpfRet(deny),
		bpfRet(allow),
	)...)
	// shutdown(fd, how): the kernel reads how as an int.
	f = append(f, on(unix.SYS_SHUTDOWN,
		bpfLoad(argLow(1)),
		bpfJump(unix.BPF_JEQ, unix.SHUT_WR, 0, 1),
		bpfRet(allow),
		bpfRet(deny),
	)...)
	// setsockopt(fd, level, optname, ...): both ints.
	f = append(f, on(unix.SYS_SETSOCKOPT,
		bpfLoad(argLow(1)),
		bpfJump(unix.BPF_JEQ, unix.IPPROTO_TCP, 0, 3),
		bpfLoad(argLow(2)),
		bpfJump(unix.BPF_JEQ, unix.TCP_FASTOPEN_CONNECT, 0, 1),
		bpfRet(deny),
		bpfRet(allow),
	)...)
	// kill(pid, sig) and tgkill(tgid, tid, sig): the kernel reads the first
	// argument as a 32-bit pid.
	for _, nr := range []uint32{unix.SYS_KILL, unix.SYS_TGKILL} {
		f = append(f, on(nr,
			bpfLoad(argLow(0)),
			bpfJump(unix.BPF_JEQ, pid, 0, 1),
			bpfRet(allow),
			bpfRet(deny),
		)...)
	}
	return append(f, bpfRet(allow)), nil
}

// restrictSyscalls installs seccompFilter on every thread. The caller has set
// no_new_privs.
func restrictSyscalls() (string, error) {
	f, err := seccompFilter(uint32(os.Getpid())) //nolint:gosec // a pid
	if err != nil {
		return "", err
	}
	prog := unix.SockFprog{Len: uint16(len(f)), Filter: &f[0]} //nolint:gosec // a short program
	r, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER,
		unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&prog)))
	runtime.KeepAlive(f)
	if errno != 0 {
		return "", fmt.Errorf("seccomp: %w", errno)
	}
	if r != 0 {
		return "", fmt.Errorf("seccomp: thread %d could not take the filter", r)
	}
	return "seccomp", nil
}
