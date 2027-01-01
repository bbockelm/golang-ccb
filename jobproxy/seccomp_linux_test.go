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
// the kernel itself answers something other than EPERM, and reports each
// call's errno ("" for success).
func syscallProbe() map[string]string {
	errOf := func(_, _ uintptr, e unix.Errno) string {
		if e == 0 {
			return ""
		}
		return e.Error()
	}
	const nobody = 0x3fffffff // no such process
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
		"tgkill other":     errOf(unix.Syscall(unix.SYS_TGKILL, nobody, nobody, 0)),
		"ptrace":           errOf(unix.Syscall6(unix.SYS_PTRACE, unix.PTRACE_PEEKDATA, nobody, 0, 0, 0, 0)),
		"io_uring_setup":   errOf(unix.Syscall(unix.SYS_IO_URING_SETUP, 0, 0, 0)),
		"sendto fastopen":  errOf(unix.Syscall6(unix.SYS_SENDTO, ^uintptr(0), 0, 0, unix.MSG_FASTOPEN, 0, 0)),
		"shutdown write":   errOf(unix.Syscall(unix.SYS_SHUTDOWN, ^uintptr(0), unix.SHUT_WR, 0)),
		"setsockopt fastopen connect": errOf(unix.Syscall6(unix.SYS_SETSOCKOPT, ^uintptr(0),
			unix.IPPROTO_TCP, unix.TCP_FASTOPEN_CONNECT, 0, 0, 0)),
		"setsockopt nodelay": errOf(unix.Syscall6(unix.SYS_SETSOCKOPT, ^uintptr(0), unix.IPPROTO_TCP, unix.TCP_NODELAY, 0, 0, 0)),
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
	}
}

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
	eperm := unix.EPERM.Error()
	for call, want := range map[string]string{
		"socket": eperm, "connect": eperm, "sendto addressed": eperm,
		"sendto": unix.EBADF.Error(), "kill other": eperm, "kill self": "", "kill parent": eperm, "unix socket": eperm,
		"tgkill other": eperm, "ptrace": eperm, "io_uring_setup": eperm,
		"sendto fastopen": eperm, "shutdown write": unix.EBADF.Error(),
		"setsockopt fastopen connect": eperm, "setsockopt nodelay": unix.EBADF.Error(),
		"clone newuser": eperm, "clone3": unix.ENOSYS.Error(), "unshare": eperm, "setns": eperm,
		"userfaultfd": eperm, "perf_event_open": eperm, "bpf": eperm, "keyctl": eperm,
		"process_madvise": eperm,
		"shutdown read":   eperm, "sendmsg fastopen": eperm, "sendmsg fastopen fresh": eperm,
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
	if last := f[len(f)-1]; last.Code != unix.BPF_RET|unix.BPF_K || last.K != unix.SECCOMP_RET_ALLOW {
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
	for _, nr := range deniedSyscalls {
		if got := runFilter(t, f, arch, nr); got != deny {
			t.Errorf("call %d: %#x", nr, got)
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
		{"setsockopt of another level", unix.SYS_SETSOCKOPT, []uint64{3, unix.SOL_SOCKET, unix.TCP_FASTOPEN_CONNECT}, allow},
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
}
