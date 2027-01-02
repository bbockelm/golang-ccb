//go:build linux && (amd64 || arm64)

package jobproxy

import (
	"encoding/binary"
	"net/netip"
	"os"
	"runtime"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// syscallProbe makes calls the filter decides on, with arguments for which
// the kernel itself answers something other than EPERM or ENOSYS, and
// reports each call's errno ("" for success).
func syscallProbe() map[string]string {
	errOf := func(_, _ uintptr, e unix.Errno) string {
		if e == 0 {
			return ""
		}
		return e.Error()
	}
	const nobody = 0x3fffffff // no such process
	root, _ := unix.BytePtrFromString("/")
	var st unix.Stat_t
	var sa unix.RawSockaddrInet4
	addr := uintptr(unsafe.Pointer(&sa))
	self := uintptr(os.Getpid())
	return map[string]string{
		"socket":           errOf(unix.Syscall(unix.SYS_SOCKET, unix.AF_INET, unix.SOCK_STREAM, 0)),
		"connect":          errOf(unix.Syscall(unix.SYS_CONNECT, ^uintptr(0), addr, unsafe.Sizeof(sa))),
		"sendto addressed": errOf(unix.Syscall6(unix.SYS_SENDTO, ^uintptr(0), 0, 0, 0, addr, unsafe.Sizeof(sa))),
		"sendto":           errOf(unix.Syscall6(unix.SYS_SENDTO, ^uintptr(0), 0, 0, 0, 0, 0)),
		"kill other":       errOf(unix.Syscall(unix.SYS_KILL, nobody, 0, 0)),
		"kill self":        errOf(unix.Syscall(unix.SYS_KILL, self, 0, 0)),
		"kill parent":      errOf(unix.Syscall(unix.SYS_KILL, uintptr(os.Getppid()), 0, 0)),
		"unix socket":      errOf(unix.Syscall(unix.SYS_SOCKET, unix.AF_UNIX, unix.SOCK_STREAM, 0)),
		// Both succeed unconfined.
		"prctl get dumpable": errOf(unix.Syscall(unix.SYS_PRCTL, unix.PR_GET_DUMPABLE, 0, 0)),
		"prctl set vma": errOf(unix.Syscall6(unix.SYS_PRCTL, unix.PR_SET_VMA, unix.PR_SET_VMA_ANON_NAME,
			0, 0, 0, 0)),
		"tgkill other":    errOf(unix.Syscall(unix.SYS_TGKILL, nobody, nobody, 0)),
		"ptrace":          errOf(unix.Syscall6(unix.SYS_PTRACE, unix.PTRACE_PEEKDATA, nobody, 0, 0, 0, 0)),
		"io_uring_setup":  errOf(unix.Syscall(unix.SYS_IO_URING_SETUP, 0, 0, 0)),
		"sendto fastopen": errOf(unix.Syscall6(unix.SYS_SENDTO, ^uintptr(0), 0, 0, unix.MSG_FASTOPEN, 0, 0)),
		"shutdown write":  errOf(unix.Syscall(unix.SYS_SHUTDOWN, ^uintptr(0), unix.SHUT_WR, 0)),
		"setsockopt fastopen connect": errOf(unix.Syscall6(unix.SYS_SETSOCKOPT, ^uintptr(0),
			unix.IPPROTO_TCP, unix.TCP_FASTOPEN_CONNECT, 0, 0, 0)),
		"setsockopt nodelay":   errOf(unix.Syscall6(unix.SYS_SETSOCKOPT, ^uintptr(0), unix.IPPROTO_TCP, unix.TCP_NODELAY, 0, 0, 0)),
		"setsockopt keepalive": errOf(unix.Syscall6(unix.SYS_SETSOCKOPT, ^uintptr(0), unix.SOL_SOCKET, unix.SO_KEEPALIVE, 0, 0, 0)),
		"setsockopt keepidle":  errOf(unix.Syscall6(unix.SYS_SETSOCKOPT, ^uintptr(0), unix.IPPROTO_TCP, unix.TCP_KEEPIDLE, 0, 0, 0)),
		"setsockopt bindtodevice": errOf(unix.Syscall6(unix.SYS_SETSOCKOPT, ^uintptr(0),
			unix.SOL_SOCKET, unix.SO_BINDTODEVICE, 0, 0, 0)),
		"setsockopt ip transparent": errOf(unix.Syscall6(unix.SYS_SETSOCKOPT, ^uintptr(0),
			unix.IPPROTO_IP, unix.IP_TRANSPARENT, 0, 0, 0)),
		"setsockopt tcp repair": errOf(unix.Syscall6(unix.SYS_SETSOCKOPT, ^uintptr(0),
			unix.IPPROTO_TCP, unix.TCP_REPAIR, 0, 0, 0)),
		// fcntl on no descriptor: EBADF where the filter lets it by.
		"fcntl getfd":         errOf(unix.Syscall(unix.SYS_FCNTL, ^uintptr(0), unix.F_GETFD, 0)),
		"fcntl setfl":         errOf(unix.Syscall(unix.SYS_FCNTL, ^uintptr(0), unix.F_SETFL, unix.O_NONBLOCK)),
		"fcntl setfl async":   errOf(unix.Syscall(unix.SYS_FCNTL, ^uintptr(0), unix.F_SETFL, unix.O_NONBLOCK|unix.O_ASYNC)),
		"fcntl dupfd cloexec": errOf(unix.Syscall(unix.SYS_FCNTL, ^uintptr(0), unix.F_DUPFD_CLOEXEC, 0)),
		"fcntl setown":        errOf(unix.Syscall(unix.SYS_FCNTL, ^uintptr(0), unix.F_SETOWN, self)),
		"fcntl setown_ex":     errOf(unix.Syscall(unix.SYS_FCNTL, ^uintptr(0), unix.F_SETOWN_EX, 0)),
		"fcntl setsig":        errOf(unix.Syscall(unix.SYS_FCNTL, ^uintptr(0), unix.F_SETSIG, uintptr(unix.SIGUSR1))),
		// CLONE_NEWUSER with CLONE_FS is a combination the kernel refuses
		// with EINVAL, so nothing is started if the filter lets it by.
		"clone newuser":   errOf(unix.Syscall(unix.SYS_CLONE, unix.CLONE_NEWUSER|unix.CLONE_FS, 0, 0)),
		"clone3":          errOf(unix.Syscall(unix.SYS_CLONE3, 0, 0, 0)),
		"unshare":         errOf(unix.Syscall(unix.SYS_UNSHARE, 0, 0, 0)),
		"setns":           errOf(unix.Syscall(unix.SYS_SETNS, ^uintptr(0), 0, 0)),
		"userfaultfd":     errOf(unix.Syscall(unix.SYS_USERFAULTFD, ^uintptr(0), 0, 0)),
		"perf_event_open": errOf(unix.Syscall6(unix.SYS_PERF_EVENT_OPEN, 0, 0, ^uintptr(0), ^uintptr(0), 0, 0)),
		"bpf":             errOf(unix.Syscall(unix.SYS_BPF, ^uintptr(0)>>33, 0, 0)),
		"keyctl":          errOf(unix.Syscall6(unix.SYS_KEYCTL, ^uintptr(0)>>33, 0, 0, 0, 0, 0)),
		"process_madvise": errOf(unix.Syscall6(unix.SYS_PROCESS_MADVISE, ^uintptr(0), 0, 0, 0, 0, 0)),
		// Allowed, these would succeed or fail with EFAULT.
		"openat":       errOf(unix.Syscall6(unix.SYS_OPENAT, atFDCWD, uintptr(unsafe.Pointer(root)), unix.O_RDONLY|unix.O_CLOEXEC, 0, 0, 0)),
		"openat2":      errOf(unix.Syscall6(unix.SYS_OPENAT2, atFDCWD, uintptr(unsafe.Pointer(root)), 0, 0, 0, 0)),
		"stat":         errOf(unix.Syscall6(fstatatNR, atFDCWD, uintptr(unsafe.Pointer(root)), uintptr(unsafe.Pointer(&st)), 0, 0, 0)),
		"statx":        errOf(unix.Syscall6(unix.SYS_STATX, atFDCWD, uintptr(unsafe.Pointer(root)), 0, 0, 0, 0)),
		"execve":       errOf(unix.Syscall(unix.SYS_EXECVE, 0, 0, 0)),
		"execveat":     errOf(unix.Syscall6(unix.SYS_EXECVEAT, atFDCWD, 0, 0, 0, 0, 0)),
		"memfd_create": errOf(unix.Syscall(unix.SYS_MEMFD_CREATE, 0, 0, 0)),
		"ioctl":        errOf(unix.Syscall(unix.SYS_IOCTL, ^uintptr(0), 0, 0)),
		// A process, not a thread: CLONE_SIGHAND without CLONE_VM, which
		// the kernel refuses with EINVAL if the filter lets it by.
		"fork": errOf(unix.Syscall(unix.SYS_CLONE, uintptr(unix.SIGCHLD)|unix.CLONE_SIGHAND, 0, 0)),
	}
}

// atFDCWD is AT_FDCWD as a system call's argument.
const atFDCWD = ^uintptr(99) // -100

// fastOpenSetUp runs before confinement: it makes the socket fastOpenProbe
// needs, and returns the probe, for a process whose descriptor 3 is a
// listener.
func fastOpenSetUp() func(service string) map[string]string {
	fresh, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	return func(service string) map[string]string {
		if err != nil {
			return map[string]string{"socket before confinement": err.Error()}
		}
		return fastOpenProbe(3, fresh, service)
	}
}

// fastOpenProbe tries to reach service from the socket in held, a listener:
// it takes the listener out of the listening state with shutdown(SHUT_RD)
// and sends to service with MSG_FASTOPEN, which connects. fresh is a socket
// that was never bound or connected, made before confinement: MSG_FASTOPEN
// on it connects whatever shutdown allows.
func fastOpenProbe(held, fresh int, service string) map[string]string {
	out := map[string]string{}
	errStr := func(err error) string {
		if err == nil {
			return ""
		}
		return err.Error()
	}
	ap, err := netip.ParseAddrPort(service)
	if err != nil {
		out["address"] = err.Error()
		return out
	}
	sa := &unix.SockaddrInet4{Port: int(ap.Port()), Addr: ap.Addr().As4()}
	out["shutdown read"] = errStr(unix.Shutdown(held, unix.SHUT_RD))
	out["sendmsg fastopen"] = errStr(unix.Sendmsg(held, []byte("x"), nil, sa, unix.MSG_FASTOPEN|unix.MSG_DONTWAIT))
	out["sendmsg fastopen fresh"] = errStr(unix.Sendmsg(fresh, []byte("x"), nil, sa, unix.MSG_FASTOPEN|unix.MSG_DONTWAIT))
	return out
}

func checkSyscallProbe(t *testing.T, got map[string]string) {
	t.Helper()
	// Calls off the list fail with ENOSYS, calls on it with refused
	// arguments with EPERM.
	eperm, enosys := unix.EPERM.Error(), unix.ENOSYS.Error()
	for call, want := range map[string]string{
		"socket": enosys, "connect": enosys, "sendto addressed": eperm,
		"sendto": unix.EBADF.Error(), "kill other": eperm, "kill self": "", "kill parent": eperm, "unix socket": enosys,
		"tgkill other": eperm, "ptrace": enosys, "io_uring_setup": enosys,
		"sendto fastopen": eperm, "shutdown write": unix.EBADF.Error(),
		"setsockopt fastopen connect": eperm, "setsockopt nodelay": unix.EBADF.Error(),
		"setsockopt keepalive": unix.EBADF.Error(), "setsockopt keepidle": unix.EBADF.Error(),
		"setsockopt bindtodevice": eperm, "setsockopt ip transparent": eperm, "setsockopt tcp repair": eperm,
		"prctl get dumpable": unix.EINVAL.Error(), "prctl set vma": unix.EINVAL.Error(),
		"fcntl getfd": unix.EBADF.Error(), "fcntl setfl": unix.EBADF.Error(), "fcntl setfl async": eperm,
		"fcntl dupfd cloexec": unix.EBADF.Error(), "fcntl setown": eperm, "fcntl setown_ex": eperm, "fcntl setsig": eperm,
		"clone newuser": eperm, "clone3": enosys, "unshare": enosys, "setns": enosys,
		"userfaultfd": enosys, "perf_event_open": enosys, "bpf": enosys, "keyctl": enosys,
		"process_madvise": enosys,
		"shutdown read":   eperm, "sendmsg fastopen": eperm, "sendmsg fastopen fresh": eperm,
		"openat": enosys, "openat2": enosys, "stat": enosys, "statx": enosys, "execve": enosys, "execveat": enosys,
		"memfd_create": enosys, "ioctl": enosys, "fork": eperm,
	} {
		if got[call] != want {
			t.Errorf("%s in the confined process: %q, want %q", call, got[call], want)
		}
	}
}

// The filter's program is accepted by the kernel's checker shape: no jump
// leaves it.
func TestSeccompFilterJumps(t *testing.T) {
	f, err := seccompFilter(1)
	if err != nil {
		t.Fatal(err)
	}
	for i, in := range f {
		if in.Code&0x07 == unix.BPF_JMP {
			if i+1+int(in.Jt) >= len(f) || i+1+int(in.Jf) >= len(f) {
				t.Errorf("instruction %d jumps past the end", i)
			}
		}
	}
	if last := f[len(f)-1]; last.Code != unix.BPF_RET|unix.BPF_K || last.K != refused {
		t.Errorf("the program ends %+v", last)
	}
}

// runFilter runs the classic BPF program f, of the instructions
// seccompFilter uses, on a call.
func runFilter(t *testing.T, f []unix.SockFilter, arch, nr uint32, args ...uint64) uint32 {
	t.Helper()
	var data [64]byte
	binary.LittleEndian.PutUint32(data[offNR:], nr)
	binary.LittleEndian.PutUint32(data[offArch:], arch)
	for i, a := range args {
		binary.LittleEndian.PutUint64(data[offArgs+8*i:], a)
	}
	var acc uint32
	for pc := 0; pc < len(f); pc++ {
		in := f[pc]
		switch in.Code {
		case unix.BPF_LD | unix.BPF_W | unix.BPF_ABS:
			acc = binary.LittleEndian.Uint32(data[in.K:])
		case unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K,
			unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K:
			var ok bool
			switch in.Code &^ (unix.BPF_JMP | unix.BPF_K) {
			case unix.BPF_JEQ:
				ok = acc == in.K
			case unix.BPF_JGE:
				ok = acc >= in.K
			default:
				ok = acc&in.K != 0
			}
			if ok {
				pc += int(in.Jt)
			} else {
				pc += int(in.Jf)
			}
		case unix.BPF_RET | unix.BPF_K:
			return in.K
		default:
			t.Fatalf("instruction %d: code %#x", pc, in.Code)
		}
	}
	t.Fatal("the program ran off its end")
	return 0
}

// The filter's decisions, call by call, for calls the probe cannot make
// safely or tell apart from the kernel's own refusals.
func TestSeccompFilterDecisions(t *testing.T) {
	const pid = 4242
	f, err := seccompFilter(pid)
	if err != nil {
		t.Fatal(err)
	}
	arch := uint32(unix.AUDIT_ARCH_X86_64)
	if runtime.GOARCH == "arm64" {
		arch = unix.AUDIT_ARCH_AARCH64
	}
	deny := unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)
	allow := uint32(unix.SECCOMP_RET_ALLOW)
	einval := unix.SECCOMP_RET_ERRNO | uint32(unix.EINVAL)
	for _, nr := range allowedSyscalls {
		if got := runFilter(t, f, arch, nr); got != allow {
			t.Errorf("listed call %d: %#x", nr, got)
		}
	}
	// Calls the child must never make: files, programs, sockets, other
	// processes, namespaces, mounts and kernel facilities.
	for _, nr := range append([]uint32{
		unix.SYS_OPENAT, unix.SYS_OPENAT2, fstatatNR, unix.SYS_STATX, unix.SYS_FACCESSAT, unix.SYS_FACCESSAT2,
		unix.SYS_READLINKAT, unix.SYS_GETDENTS64, unix.SYS_CHDIR, unix.SYS_FCHDIR, unix.SYS_TRUNCATE, unix.SYS_FTRUNCATE,
		unix.SYS_UNLINKAT, unix.SYS_RENAMEAT2, unix.SYS_MKDIRAT, unix.SYS_LINKAT, unix.SYS_SYMLINKAT,
		unix.SYS_EXECVE, unix.SYS_EXECVEAT, unix.SYS_MEMFD_CREATE, unix.SYS_IOCTL, unix.SYS_DUP3,
		unix.SYS_SOCKET, unix.SYS_SOCKETPAIR, unix.SYS_CONNECT, unix.SYS_BIND, unix.SYS_LISTEN, unix.SYS_SENDMMSG,
		unix.SYS_PTRACE, unix.SYS_PROCESS_VM_READV, unix.SYS_PROCESS_VM_WRITEV, unix.SYS_PIDFD_OPEN, unix.SYS_PIDFD_GETFD,
		unix.SYS_PIDFD_SEND_SIGNAL, unix.SYS_TKILL, unix.SYS_RT_SIGQUEUEINFO, unix.SYS_RT_TGSIGQUEUEINFO,
		unix.SYS_IO_URING_SETUP, unix.SYS_IO_URING_ENTER, unix.SYS_IO_URING_REGISTER,
		unix.SYS_UNSHARE, unix.SYS_SETNS, unix.SYS_MOUNT, unix.SYS_UMOUNT2, unix.SYS_PIVOT_ROOT, unix.SYS_CHROOT,
		unix.SYS_FSOPEN, unix.SYS_FSMOUNT, unix.SYS_MOVE_MOUNT, unix.SYS_OPEN_TREE, unix.SYS_OPEN_BY_HANDLE_AT,
		unix.SYS_KEYCTL, unix.SYS_ADD_KEY, unix.SYS_REQUEST_KEY, unix.SYS_BPF, unix.SYS_PERF_EVENT_OPEN,
		unix.SYS_USERFAULTFD, unix.SYS_PROCESS_MADVISE, unix.SYS_KEXEC_LOAD, unix.SYS_FINIT_MODULE,
		unix.SYS_SECCOMP, unix.SYS_SETUID, unix.SYS_SETGID, unix.SYS_WAIT4,
	}, archRefused...) {
		if got := runFilter(t, f, arch, nr); got != refused {
			t.Errorf("call %d: %#x, want refused", nr, got)
		}
	}
	const threadFlags = unix.CLONE_VM | unix.CLONE_FS | unix.CLONE_FILES | unix.CLONE_SIGHAND |
		unix.CLONE_SYSVSEM | unix.CLONE_THREAD
	for _, tc := range []struct {
		name string
		nr   uint32
		args []uint64
		want uint32
	}{
		{"another architecture", 0, nil, deny},
		{"clone of a thread", unix.SYS_CLONE, []uint64{threadFlags}, allow},
		{"clone into a new user namespace", unix.SYS_CLONE, []uint64{unix.CLONE_NEWUSER}, deny},
		{"clone into a new network namespace", unix.SYS_CLONE, []uint64{uint64(unix.SIGCHLD) | unix.CLONE_NEWNET}, deny},
		{"clone into a new mount namespace", unix.SYS_CLONE, []uint64{unix.CLONE_NEWNS}, deny},
		{"clone of a process", unix.SYS_CLONE, []uint64{uint64(unix.SIGCHLD)}, deny},
		{"clone of a thread in a new namespace", unix.SYS_CLONE, []uint64{threadFlags | unix.CLONE_NEWNET}, deny},
		{"clone3", unix.SYS_CLONE3, nil, unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSYS)},
		{"sendto", unix.SYS_SENDTO, []uint64{3, 0, 1, unix.MSG_NOSIGNAL, 0, 0}, allow},
		{"sendto addressed", unix.SYS_SENDTO, []uint64{3, 0, 1, 0, 0x1000, 16}, deny},
		{"sendto addressed above 4G", unix.SYS_SENDTO, []uint64{3, 0, 1, 0, 1 << 32, 16}, deny},
		{"sendto fastopen", unix.SYS_SENDTO, []uint64{3, 0, 1, unix.MSG_FASTOPEN, 0, 0}, deny},
		{"sendmsg", unix.SYS_SENDMSG, []uint64{3, 0x1000, unix.MSG_NOSIGNAL}, allow},
		{"sendmsg fastopen", unix.SYS_SENDMSG, []uint64{3, 0x1000, unix.MSG_FASTOPEN | unix.MSG_DONTWAIT}, deny},
		{"shutdown write", unix.SYS_SHUTDOWN, []uint64{3, unix.SHUT_WR}, allow},
		{"shutdown read", unix.SYS_SHUTDOWN, []uint64{3, unix.SHUT_RD}, deny},
		{"shutdown both", unix.SYS_SHUTDOWN, []uint64{3, unix.SHUT_RDWR}, deny},
		{"setsockopt fastopen connect", unix.SYS_SETSOCKOPT, []uint64{3, unix.IPPROTO_TCP, unix.TCP_FASTOPEN_CONNECT}, deny},
		{"setsockopt nodelay", unix.SYS_SETSOCKOPT, []uint64{3, unix.IPPROTO_TCP, unix.TCP_NODELAY}, allow},
		{"setsockopt keepalive", unix.SYS_SETSOCKOPT, []uint64{3, unix.SOL_SOCKET, unix.SO_KEEPALIVE}, allow},
		{"setsockopt keepidle", unix.SYS_SETSOCKOPT, []uint64{3, unix.IPPROTO_TCP, unix.TCP_KEEPIDLE}, allow},
		{"setsockopt keepintvl", unix.SYS_SETSOCKOPT, []uint64{3, unix.IPPROTO_TCP, unix.TCP_KEEPINTVL}, allow},
		{"setsockopt keepcnt", unix.SYS_SETSOCKOPT, []uint64{3, unix.IPPROTO_TCP, unix.TCP_KEEPCNT}, allow},
		{"setsockopt nodelay, high bits set", unix.SYS_SETSOCKOPT, []uint64{3, 1<<32 | unix.IPPROTO_TCP, 1<<32 | unix.TCP_NODELAY}, allow},
		// TCP_FASTOPEN_CONNECT's number at SOL_SOCKET is SO_RCVLOWAT.
		{"setsockopt of another level", unix.SYS_SETSOCKOPT, []uint64{3, unix.SOL_SOCKET, unix.TCP_FASTOPEN_CONNECT}, deny},
		{"setsockopt keepalive at tcp", unix.SYS_SETSOCKOPT, []uint64{3, unix.IPPROTO_TCP, unix.SO_KEEPALIVE}, deny},
		{"setsockopt linger", unix.SYS_SETSOCKOPT, []uint64{3, unix.SOL_SOCKET, unix.SO_LINGER}, deny},
		{"setsockopt bindtodevice", unix.SYS_SETSOCKOPT, []uint64{3, unix.SOL_SOCKET, unix.SO_BINDTODEVICE}, deny},
		{"setsockopt attach filter", unix.SYS_SETSOCKOPT, []uint64{3, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER}, deny},
		{"setsockopt mark", unix.SYS_SETSOCKOPT, []uint64{3, unix.SOL_SOCKET, unix.SO_MARK}, deny},
		{"setsockopt reuseport", unix.SYS_SETSOCKOPT, []uint64{3, unix.SOL_SOCKET, unix.SO_REUSEPORT}, deny},
		{"setsockopt tcp repair", unix.SYS_SETSOCKOPT, []uint64{3, unix.IPPROTO_TCP, unix.TCP_REPAIR}, deny},
		{"setsockopt tcp ulp", unix.SYS_SETSOCKOPT, []uint64{3, unix.IPPROTO_TCP, unix.TCP_ULP}, deny},
		{"setsockopt tcp fastopen", unix.SYS_SETSOCKOPT, []uint64{3, unix.IPPROTO_TCP, unix.TCP_FASTOPEN}, deny},
		{"setsockopt ip transparent", unix.SYS_SETSOCKOPT, []uint64{3, unix.IPPROTO_IP, unix.IP_TRANSPARENT}, deny},
		{"setsockopt ipv6 v6only", unix.SYS_SETSOCKOPT, []uint64{3, unix.IPPROTO_IPV6, unix.IPV6_V6ONLY}, deny},
		{"fcntl getfd", unix.SYS_FCNTL, []uint64{3, unix.F_GETFD}, allow},
		{"fcntl setfd", unix.SYS_FCNTL, []uint64{3, unix.F_SETFD, unix.FD_CLOEXEC}, allow},
		{"fcntl getfl", unix.SYS_FCNTL, []uint64{3, unix.F_GETFL}, allow},
		{"fcntl setfl", unix.SYS_FCNTL, []uint64{3, unix.F_SETFL, unix.O_RDWR | unix.O_NONBLOCK}, allow},
		{"fcntl dupfd cloexec", unix.SYS_FCNTL, []uint64{3, unix.F_DUPFD_CLOEXEC, 0}, allow},
		// The kernel reads cmd as 32 bits.
		{"fcntl getfd, high bits set", unix.SYS_FCNTL, []uint64{3, 1<<32 | unix.F_GETFD}, allow},
		{"fcntl setfl async", unix.SYS_FCNTL, []uint64{3, unix.F_SETFL, unix.O_ASYNC}, deny},
		{"fcntl setfl async nonblock", unix.SYS_FCNTL, []uint64{3, unix.F_SETFL, unix.O_NONBLOCK | unix.O_ASYNC}, deny},
		{"fcntl setown", unix.SYS_FCNTL, []uint64{3, unix.F_SETOWN, 1}, deny},
		{"fcntl setown, high bits set", unix.SYS_FCNTL, []uint64{3, 1<<32 | unix.F_SETOWN, 1}, deny},
		{"fcntl setown_ex", unix.SYS_FCNTL, []uint64{3, unix.F_SETOWN_EX, 0x1000}, deny},
		{"fcntl setsig", unix.SYS_FCNTL, []uint64{3, unix.F_SETSIG, uint64(unix.SIGUSR1)}, deny},
		{"fcntl dupfd", unix.SYS_FCNTL, []uint64{3, unix.F_DUPFD, 0}, deny},
		{"fcntl setlease", unix.SYS_FCNTL, []uint64{3, unix.F_SETLEASE, unix.F_RDLCK}, deny},
		{"fcntl notify", unix.SYS_FCNTL, []uint64{3, unix.F_NOTIFY, 0}, deny},
		{"fcntl setlk", unix.SYS_FCNTL, []uint64{3, unix.F_SETLK, 0x1000}, deny},
		{"fcntl setpipe_sz", unix.SYS_FCNTL, []uint64{3, unix.F_SETPIPE_SZ, 4096}, deny},
		{"prctl set vma", unix.SYS_PRCTL, []uint64{unix.PR_SET_VMA, unix.PR_SET_VMA_ANON_NAME, 0x1000, 0x1000, 0x2000}, einval},
		{"prctl set no_new_privs", unix.SYS_PRCTL, []uint64{unix.PR_SET_NO_NEW_PRIVS, 1}, einval},
		{"prctl set dumpable", unix.SYS_PRCTL, []uint64{unix.PR_SET_DUMPABLE, 1}, einval},
		{"prctl set ptracer", unix.SYS_PRCTL, []uint64{unix.PR_SET_PTRACER, 1}, einval},
		// prlimit64(pid, resource, new, old): only reading the process's
		// own limits.
		{"prlimit64 reading its own", unix.SYS_PRLIMIT64, []uint64{0, unix.RLIMIT_NOFILE, 0, 0x1000}, allow},
		{"prlimit64 setting its own", unix.SYS_PRLIMIT64, []uint64{0, unix.RLIMIT_NOFILE, 0x1000, 0}, deny},
		{"prlimit64 setting its own, above 4G", unix.SYS_PRLIMIT64, []uint64{0, unix.RLIMIT_NOFILE, 1 << 32, 0}, deny},
		{"prlimit64 reading another's", unix.SYS_PRLIMIT64, []uint64{1, unix.RLIMIT_NOFILE, 0, 0x1000}, deny},
		{"prlimit64 reading its own by pid", unix.SYS_PRLIMIT64, []uint64{pid, unix.RLIMIT_NOFILE, 0, 0x1000}, deny},
		{"prlimit64 setting another's", unix.SYS_PRLIMIT64, []uint64{1, unix.RLIMIT_NOFILE, 0x1000, 0}, deny},
		{"kill self", unix.SYS_KILL, []uint64{pid, 0}, allow},
		{"kill other", unix.SYS_KILL, []uint64{1, 0}, deny},
		{"tgkill other", unix.SYS_TGKILL, []uint64{1, 1, 0}, deny},
		{"read", unix.SYS_READ, []uint64{3, 0, 1}, allow},
	} {
		a := arch
		if tc.name == "another architecture" {
			a, tc.nr = unix.AUDIT_ARCH_I386, unix.SYS_READ
		}
		if got := runFilter(t, f, a, tc.nr, tc.args...); got != tc.want {
			t.Errorf("%s: %#x, want %#x", tc.name, got, tc.want)
		}
	}
	// amd64's x32 convention: the same numbers with bit 30 set, refused
	// even for listed calls.
	if runtime.GOARCH == "amd64" {
		for _, nr := range append([]uint32{unix.SYS_READ, unix.SYS_WRITE, unix.SYS_FUTEX, unix.SYS_KILL, unix.SYS_FCNTL,
			unix.SYS_SOCKET, unix.SYS_OPENAT}, allowedSyscalls...) {
			if got := runFilter(t, f, arch, 0x40000000|nr, pid, 0); got != deny {
				t.Errorf("x32 call %d: %#x, want %#x", nr, got, deny)
			}
		}
	}
}
