package jobproxy

import "golang.org/x/sys/unix"

// recvFlags has the kernel mark received descriptors close-on-exec.
const recvFlags = unix.MSG_CMSG_CLOEXEC
