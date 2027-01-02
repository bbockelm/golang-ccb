//go:build linux

package jobproxy

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// landlockABI returns the Landlock ABI version the kernel has.
func landlockABI() (int, error) {
	v, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if errno != 0 {
		return 0, fmt.Errorf("landlock: %w", errno)
	}
	return int(v), nil //nolint:gosec // a small version number
}

// ConfinementAvailable reports what Confine would apply: the seccomp
// allowlist, which it requires, and Landlock where the kernel has it.
func ConfinementAvailable() (string, error) {
	if err := seccompAvailable(); err != nil {
		return "", err
	}
	how := seccompLayer
	if abi, err := landlockABI(); err == nil {
		how += fmt.Sprintf(" + landlock (ABI %d)", abi)
	}
	return how, nil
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

// seccompLayer names the seccomp filter in what Confine reports.
const seccompLayer = "seccomp allowlist"

// Confine confines every thread of the process for good: under the seccomp
// allowlist (seccompFilter), which it requires, and, where the kernel has
// Landlock, in a Landlock domain that allows nothing (landlockAttr). It
// returns the layers applied. Without the seccomp filter (a kernel without
// seccomp, or an architecture it has no filter for) it applies Landlock
// alone if it can and returns an error wrapping ErrNoConfinement.
func Confine() (string, error) { return confine(false) }

// confine is Confine, with Landlock left out when skipLandlock is set:
// how the child runs on a kernel without it, which tests use.
func confine(skipLandlock bool) (string, error) {
	// Where a step applies to the calling thread only (no_new_privs under
	// cgo, which the TSYNC steps after it need), every step must run on it.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	seccompErr := seccompAvailable()
	// Go makes a call on every thread only in a program without cgo; with
	// cgo, a kernel that has TSYNC does it itself.
	err := allThreads(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0)
	tsync := errors.Is(err, syscall.ENOTSUP)
	if tsync {
		err = unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
	}
	if err != nil {
		return "", fmt.Errorf("prctl(PR_SET_NO_NEW_PRIVS): %w", err)
	}
	var layers []string
	if !skipLandlock {
		// Without Landlock in the kernel (before 5.13, or not in lsm=),
		// the seccomp allowlist and the account split confine the child.
		if abi, err := landlockABI(); err == nil {
			if err := restrictLandlock(abi, tsync); err != nil {
				layers = append(layers, "landlock not applied: "+err.Error())
			} else {
				layers = append(layers, fmt.Sprintf("landlock (ABI %d)", abi))
			}
		}
	}
	if seccompErr != nil {
		return strings.Join(layers, " + "), seccompErr
	}
	if err := restrictSyscalls(); err != nil {
		return strings.Join(layers, " + "), err
	}
	return strings.Join(append([]string{seccompLayer}, layers...), " + "), nil
}

// restrictLandlock puts every thread in a Landlock domain that allows
// nothing the ABI governs.
func restrictLandlock(abi int, tsync bool) error {
	attr := landlockAttr(abi)
	fd, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0)
	if errno != 0 {
		return fmt.Errorf("landlock_create_ruleset: %w", errno)
	}
	defer func() { _ = unix.Close(int(fd)) }() //nolint:gosec // a descriptor
	if tsync {
		if _, _, errno := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, fd, unix.LANDLOCK_RESTRICT_SELF_TSYNC, 0); errno != 0 {
			return fmt.Errorf("landlock_restrict_self: %w", errno)
		}
		return nil
	}
	if err := allThreads(unix.SYS_LANDLOCK_RESTRICT_SELF, fd, 0, 0); err != nil {
		return fmt.Errorf("landlock_restrict_self: %w", err)
	}
	return nil
}

func allThreads(trap, a1, a2, a3 uintptr) error {
	_, _, errno := syscall.AllThreadsSyscall(trap, a1, a2, a3)
	if errno != 0 {
		return errno
	}
	return nil
}
