//go:build linux && (amd64 || arm64)

package jobproxy

import (
	"os"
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
	}
}

func checkSyscallProbe(t *testing.T, got map[string]string) {
	t.Helper()
	eperm := unix.EPERM.Error()
	for call, want := range map[string]string{
		"socket": eperm, "connect": eperm, "sendto addressed": eperm,
		"sendto": unix.EBADF.Error(), "kill other": eperm, "kill self": "", "kill parent": eperm, "unix socket": eperm,
		"tgkill other": eperm, "ptrace": eperm, "io_uring_setup": eperm,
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
