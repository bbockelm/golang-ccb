//go:build linux && (amd64 || arm64)

package jobproxy

import (
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// allowedSyscalls are the calls the child may make once confined, on both
// architectures, with no check of their arguments: what the Go runtime needs
// (memory, threads' futexes and signals, the network poller, timers, and
// pread64 on the cgroup files it opened at start to size GOMAXPROCS) and
// what the child does (accept on its listener, read and write its
// connections and socket pair, pass a descriptor, close). The calls with
// arguments checked are in seccompFilter. The list was found by running the
// child's tests with unlisted calls logged (SECCOMP_RET_LOG) and reading the
// kernel's log; the one logged call left out is openat, from the time
// package loading the local zone, which then falls back to UTC.
var allowedSyscalls = []uint32{
	unix.SYS_READ, unix.SYS_PREAD64, unix.SYS_WRITE, unix.SYS_READV, unix.SYS_WRITEV, unix.SYS_CLOSE,
	unix.SYS_ACCEPT4, unix.SYS_RECVMSG, unix.SYS_RECVFROM,
	unix.SYS_GETSOCKNAME, unix.SYS_GETPEERNAME, unix.SYS_GETSOCKOPT,
	unix.SYS_EPOLL_CTL, unix.SYS_EPOLL_PWAIT, unix.SYS_EPOLL_PWAIT2,
	unix.SYS_FUTEX, unix.SYS_MMAP, unix.SYS_MUNMAP, unix.SYS_MPROTECT, unix.SYS_MADVISE, unix.SYS_BRK,
	unix.SYS_RT_SIGACTION, unix.SYS_RT_SIGPROCMASK, unix.SYS_RT_SIGRETURN, unix.SYS_SIGALTSTACK,
	unix.SYS_CLOCK_GETTIME, unix.SYS_NANOSLEEP, unix.SYS_CLOCK_NANOSLEEP, unix.SYS_RESTART_SYSCALL,
	unix.SYS_SCHED_YIELD, unix.SYS_SCHED_GETAFFINITY, unix.SYS_GETPID, unix.SYS_GETTID,
	unix.SYS_EXIT, unix.SYS_EXIT_GROUP, unix.SYS_GETRANDOM,
	// A thread that glibc starts (in a program built with cgo) registers
	// these.
	unix.SYS_SET_ROBUST_LIST, unix.SYS_RSEQ,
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
func on(nr uint32, body ...unix.SockFilter) []unix.SockFilter { return when(nr, body...) }

// when is the block for an accumulator equal to k: a jump past body for
// other values, which leaves the accumulator as it was, then body, which
// ends every path in a return.
func when(k uint32, body ...unix.SockFilter) []unix.SockFilter {
	return append([]unix.SockFilter{bpfJump(unix.BPF_JEQ, k, 0, uint8(len(body)))}, body...) //nolint:gosec // short blocks
}

// oneOf returns allow for an accumulator equal to one of ks and deny for
// any other value.
func oneOf(allow, deny uint32, ks ...uint32) []unix.SockFilter {
	f := make([]unix.SockFilter, 0, len(ks)+2)
	for i, k := range ks {
		f = append(f, bpfJump(unix.BPF_JEQ, k, uint8(len(ks)-i), 0)) //nolint:gosec // short lists
	}
	return append(f, bpfRet(deny), bpfRet(allow))
}

// tcpSockopts and socketSockopts are the options the child may set, at
// IPPROTO_TCP and SOL_SOCKET: the net package sets TCP_NODELAY and
// keep-alives on each connection it accepts. The child sets no option on
// its socket pair or its listener.
var (
	tcpSockopts    = []uint32{unix.TCP_NODELAY, unix.TCP_KEEPIDLE, unix.TCP_KEEPINTVL, unix.TCP_KEEPCNT}
	socketSockopts = []uint32{unix.SO_KEEPALIVE}
)

// fcntlCmds are the fcntl commands the child may use, beside F_SETFL: the
// runtime and the os and net packages read and set close-on-exec and the
// status flags, and duplicate a descriptor with F_DUPFD_CLOEXEC. Owner and
// signal commands (F_SETOWN, F_SETOWN_EX, F_SETSIG), leases, locks and
// notifications are refused.
var fcntlCmds = []uint32{unix.F_GETFD, unix.F_SETFD, unix.F_GETFL, unix.F_DUPFD_CLOEXEC}

// refused is the answer to a call that is not on the list: ENOSYS, as if
// the kernel did not have it, so that code that probes for a newer call
// falls back as it would on an older kernel, where EPERM can read as a
// failure worth retrying or reporting. A call on the list made with
// arguments the filter refuses fails with EPERM.
const refused = unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSYS)

// seccompFilter is the child's filter for a process with id pid: an
// allowlist. Anything not allowed fails with ENOSYS (refused), which leaves
// the child no way to open a file, start a program, make or connect a
// socket, or reach any kernel facility it does not use.
//   - a call of another architecture's convention is refused;
//   - allowedSyscalls are allowed;
//   - clone is allowed for a thread (CLONE_THREAD) without a CLONE_NEW*
//     flag; clone3 is refused, so callers fall back to clone, whose flags a
//     filter can read;
//   - prctl fails with EINVAL, as for an option the kernel does not have;
//   - fcntl is allowed for fcntlCmds, and for F_SETFL without O_ASYNC;
//   - sendto is allowed without a destination address or MSG_FASTOPEN, and
//     sendmsg without MSG_FASTOPEN;
//   - shutdown is allowed only for SHUT_WR: SHUT_RD on the listener would
//     return it to a state from which it can connect;
//   - setsockopt is allowed for tcpSockopts and socketSockopts only, which
//     leaves out TCP_FASTOPEN_CONNECT;
//   - prlimit64 is allowed to read the process's own limits;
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
	unlisted := refused
	if seccompLogUnlisted {
		unlisted = unix.SECCOMP_RET_LOG
	}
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
	for _, nr := range allowedSyscalls {
		f = append(f, bpfJump(unix.BPF_JEQ, nr, 0, 1), bpfRet(allow))
	}
	f = append(f, on(unix.SYS_CLONE3, bpfRet(refused))...)
	// prctl: the runtime names its mappings with PR_SET_VMA until a call
	// fails with EINVAL, which the kernel answers for an option it does not
	// know. Every option gets that answer.
	f = append(f, on(unix.SYS_PRCTL, bpfRet(unix.SECCOMP_RET_ERRNO|uint32(unix.EINVAL)))...)
	// Every block below loads an argument and so ends in returns.
	// clone(flags, ...) on both architectures.
	f = append(f, on(unix.SYS_CLONE,
		bpfLoad(argLow(0)),
		bpfJump(unix.BPF_JSET, cloneNewFlags, 1, 0),
		bpfJump(unix.BPF_JSET, unix.CLONE_THREAD, 1, 0),
		bpfRet(deny),
		bpfRet(allow),
	)...)
	// fcntl(fd, cmd, arg): the kernel reads cmd as an unsigned int, and
	// F_SETFL's flags as an int.
	fcntl := append([]unix.SockFilter{bpfLoad(argLow(1))}, when(unix.F_SETFL,
		bpfLoad(argLow(2)),
		bpfJump(unix.BPF_JSET, unix.O_ASYNC, 0, 1),
		bpfRet(deny),
		bpfRet(allow),
	)...)
	f = append(f, on(unix.SYS_FCNTL, append(fcntl, oneOf(allow, deny, fcntlCmds...)...)...)...)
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
	setsockopt := []unix.SockFilter{bpfLoad(argLow(1))}
	setsockopt = append(setsockopt, when(unix.IPPROTO_TCP,
		append([]unix.SockFilter{bpfLoad(argLow(2))}, oneOf(allow, deny, tcpSockopts...)...)...)...)
	setsockopt = append(setsockopt, when(unix.SOL_SOCKET,
		append([]unix.SockFilter{bpfLoad(argLow(2))}, oneOf(allow, deny, socketSockopts...)...)...)...)
	f = append(f, on(unix.SYS_SETSOCKOPT, append(setsockopt, bpfRet(deny))...)...)
	// prlimit64(pid, resource, new, old): reading the process's own limits
	// (pid 0, no new limit), as descriptorLimit does.
	f = append(f, on(unix.SYS_PRLIMIT64,
		bpfLoad(argLow(0)),
		bpfJump(unix.BPF_JEQ, 0, 0, 5),
		bpfLoad(argLow(2)),
		bpfJump(unix.BPF_JEQ, 0, 0, 3),
		bpfLoad(argHigh(2)),
		bpfJump(unix.BPF_JEQ, 0, 0, 1),
		bpfRet(allow),
		bpfRet(deny),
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
	return append(f, bpfRet(unlisted)), nil
}

// seccompAvailable reports whether the kernel has seccomp filters.
func seccompAvailable() error {
	if _, err := unix.PrctlRetInt(unix.PR_GET_SECCOMP, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("%w: seccomp: %v", ErrNoConfinement, err) //nolint:errorlint // one wrapped error
	}
	return nil
}

// restrictSyscalls installs seccompFilter on every thread. The caller has set
// no_new_privs.
func restrictSyscalls() error {
	f, err := seccompFilter(uint32(os.Getpid())) //nolint:gosec // a pid
	if err != nil {
		return err
	}
	prog := unix.SockFprog{Len: uint16(len(f)), Filter: &f[0]} //nolint:gosec // a short program
	r, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER,
		unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&prog)))
	runtime.KeepAlive(f)
	if errno != 0 {
		return fmt.Errorf("seccomp: %w", errno)
	}
	if r != 0 {
		return fmt.Errorf("seccomp: thread %d could not take the filter", r)
	}
	return nil
}
