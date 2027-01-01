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
// given. io_uring is denied because its operations are not filtered.
var deniedSyscalls = []uint32{
	unix.SYS_SOCKET, unix.SYS_SOCKETPAIR, unix.SYS_CONNECT, unix.SYS_BIND,
	unix.SYS_SENDMMSG,
	unix.SYS_PTRACE, unix.SYS_PROCESS_VM_READV, unix.SYS_PROCESS_VM_WRITEV,
	unix.SYS_PIDFD_GETFD, unix.SYS_PIDFD_SEND_SIGNAL,
	unix.SYS_TKILL, unix.SYS_RT_SIGQUEUEINFO, unix.SYS_RT_TGSIGQUEUEINFO,
	unix.SYS_IO_URING_SETUP, unix.SYS_IO_URING_ENTER, unix.SYS_IO_URING_REGISTER,
}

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

// seccompFilter is the child's filter for a process with id pid:
//   - a call of another architecture's convention is refused;
//   - deniedSyscalls are refused;
//   - sendto with a destination address is refused;
//   - kill and tgkill are allowed only for the process itself.
//
// sendmsg cannot be inspected by a filter (its address is behind a pointer);
// with no way to make a socket or connect one, the child has only its
// listener, its connected socket pair and accepted TCP connections, none of
// which can send to a new destination.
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
	deny := uint32(unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM))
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
	// sendto(fd, buf, len, flags, dest_addr, addrlen): dest_addr must be 0.
	f = append(f,
		bpfJump(unix.BPF_JEQ, unix.SYS_SENDTO, 0, 6),
		bpfLoad(argLow(4)),
		bpfJump(unix.BPF_JEQ, 0, 0, 3),
		bpfLoad(argHigh(4)),
		bpfJump(unix.BPF_JEQ, 0, 0, 1),
		bpfRet(allow),
		bpfRet(deny),
	)
	// kill(pid, sig) and tgkill(tgid, tid, sig): the kernel reads the first
	// argument as a 32-bit pid.
	for _, nr := range []uint32{unix.SYS_KILL, unix.SYS_TGKILL} {
		f = append(f,
			bpfJump(unix.BPF_JEQ, nr, 0, 4),
			bpfLoad(argLow(0)),
			bpfJump(unix.BPF_JEQ, pid, 0, 1),
			bpfRet(allow),
			bpfRet(deny),
		)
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
