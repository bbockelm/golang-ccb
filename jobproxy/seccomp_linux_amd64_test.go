//go:build linux && amd64

package jobproxy

import "golang.org/x/sys/unix"

// fstatatNR is the stat call by directory descriptor.
const fstatatNR = unix.SYS_NEWFSTATAT

// archRefused are amd64's own calls the child must never make.
var archRefused = []uint32{
	unix.SYS_OPEN, unix.SYS_CREAT, unix.SYS_STAT, unix.SYS_LSTAT, unix.SYS_ACCESS, unix.SYS_FORK, unix.SYS_VFORK,
	unix.SYS_DUP2, unix.SYS_ARCH_PRCTL, unix.SYS_UNLINK, unix.SYS_RENAME, unix.SYS_MKDIR, unix.SYS_READLINK,
}
