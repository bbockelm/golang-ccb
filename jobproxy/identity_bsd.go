//go:build unix && !linux

package jobproxy

import (
	"fmt"
	"syscall"
)

// DropIdentity makes the real, effective and saved user and group ids uid and
// gid, with gid the only supplementary group when the process may set them. A
// process that was started with root among its ids loses it; DropIdentity
// then checks that it cannot get it back.
func DropIdentity(uid, gid int) error {
	if syscall.Geteuid() != 0 && syscall.Getuid() == 0 {
		if err := syscall.Seteuid(0); err != nil {
			return fmt.Errorf("seteuid(0): %w", err)
		}
	}
	if syscall.Geteuid() == 0 {
		if err := syscall.Setgroups([]int{gid}); err != nil {
			return fmt.Errorf("setgroups(%d): %w", gid, err)
		}
	}
	// With root, or to the effective id, these set the real, effective and
	// saved ids together.
	if err := syscall.Setgid(gid); err != nil {
		return fmt.Errorf("setgid(%d): %w", gid, err)
	}
	if err := syscall.Setuid(uid); err != nil {
		return fmt.Errorf("setuid(%d): %w", uid, err)
	}
	return checkIdentity(uid, gid)
}

func checkIdentity(uid, gid int) error {
	if syscall.Getuid() != uid || syscall.Geteuid() != uid || syscall.Getgid() != gid || syscall.Getegid() != gid {
		return fmt.Errorf("ids are %d/%d and %d/%d, not %d and %d",
			syscall.Getuid(), syscall.Geteuid(), syscall.Getgid(), syscall.Getegid(), uid, gid)
	}
	if uid != 0 && syscall.Setuid(0) == nil {
		return fmt.Errorf("the process could take root back")
	}
	return nil
}
