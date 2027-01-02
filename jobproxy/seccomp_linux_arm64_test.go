//go:build linux && arm64

package jobproxy

import "golang.org/x/sys/unix"

// fstatatNR is the stat call by directory descriptor.
const fstatatNR = unix.SYS_FSTATAT

// archRefused are arm64's own calls the child must never make.
var archRefused = []uint32{}
