//go:build unix && !linux

package jobproxy

// recvFlags: these systems cannot mark received descriptors close-on-exec as
// they arrive; frameReader does it under syscall.ForkLock.
const recvFlags = 0
