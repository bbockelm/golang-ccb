//go:build linux

package jobproxy

import (
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// landlockABI returns the Landlock ABI version the kernel has.
func landlockABI() (int, error) {
	v, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if errno != 0 {
		return 0, fmt.Errorf("%w: Landlock: %v", ErrNoConfinement, errno) //nolint:errorlint // one wrapped error
	}
	return int(v), nil //nolint:gosec // a small version number
}

// ConfinementAvailable reports the mechanism Confine would use.
func ConfinementAvailable() (string, error) {
	abi, err := landlockABI()
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("landlock (ABI %d)", abi), nil
}

// landlockAttr handles every access right the ABI knows and allows none: no
// file may be opened or made, and from ABI 4 no TCP port bound or connected
// to; from ABI 6 signals to processes outside the domain and abstract Unix
// sockets are refused too. Tracing a process outside the domain is refused
// at every ABI.
func landlockAttr(abi int) unix.LandlockRulesetAttr {
	var a unix.LandlockRulesetAttr
	a.Handled_access_fs = 1<<13 - 1 // ABI 1: LANDLOCK_ACCESS_FS_EXECUTE to _MAKE_SYM
	if abi >= 2 {
		a.Handled_access_fs |= unix.LANDLOCK_ACCESS_FS_REFER
	}
	if abi >= 3 {
		a.Handled_access_fs |= unix.LANDLOCK_ACCESS_FS_TRUNCATE
	}
	if abi >= 4 {
		a.Handled_access_net = unix.LANDLOCK_ACCESS_NET_BIND_TCP | unix.LANDLOCK_ACCESS_NET_CONNECT_TCP
	}
	if abi >= 5 {
		a.Handled_access_fs |= unix.LANDLOCK_ACCESS_FS_IOCTL_DEV
	}
	if abi >= 6 {
		a.Scoped = unix.LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | unix.LANDLOCK_SCOPE_SIGNAL
	}
	return a
}

// errNoSeccomp reports that there is no seccomp filter for this
// architecture.
var errNoSeccomp = errors.New("no seccomp filter")

// Confine puts every thread of the process in a Landlock domain that allows
// nothing (landlockAttr), then, on amd64 and arm64, under a seccomp filter
// (seccompFilter). Neither can be lifted.
func Confine() (string, error) {
	// Where a step applies to the calling thread only (no_new_privs under
	// cgo, which the TSYNC steps after it need), every step must run on it.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	abi, err := landlockABI()
	if err != nil {
		return "", err
	}
	attr := landlockAttr(abi)
	fd, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0)
	if errno != 0 {
		return "", fmt.Errorf("landlock_create_ruleset: %w", errno)
	}
	defer func() { _ = unix.Close(int(fd)) }() //nolint:gosec // a descriptor
	// Go makes a call on every thread only in a program without cgo; with
	// cgo, a kernel that has TSYNC does it itself.
	err = allThreads(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0)
	tsync := errors.Is(err, syscall.ENOTSUP)
	if tsync {
		err = unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
	}
	if err != nil {
		return "", fmt.Errorf("prctl(PR_SET_NO_NEW_PRIVS): %w", err)
	}
	if tsync {
		if _, _, errno := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, fd, unix.LANDLOCK_RESTRICT_SELF_TSYNC, 0); errno != 0 {
			return "", fmt.Errorf("landlock_restrict_self: %w", errno)
		}
	} else if err := allThreads(unix.SYS_LANDLOCK_RESTRICT_SELF, fd, 0, 0); err != nil {
		return "", fmt.Errorf("landlock_restrict_self: %w", err)
	}
	how := fmt.Sprintf("landlock (ABI %d)", abi)
	switch filter, err := restrictSyscalls(); {
	case err == nil:
		how += " and " + filter
	case errors.Is(err, errNoSeccomp):
		how += "; " + err.Error()
	default:
		return "", err
	}
	return how, nil
}

func allThreads(trap, a1, a2, a3 uintptr) error {
	_, _, errno := syscall.AllThreadsSyscall(trap, a1, a2, a3)
	if errno != 0 {
		return errno
	}
	return nil
}
