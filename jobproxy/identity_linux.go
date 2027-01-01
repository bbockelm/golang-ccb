//go:build linux

package jobproxy

import (
	"fmt"
	"syscall"

	"golang.org/x/sys/unix"
)

// DropIdentity makes the real, effective and saved user and group ids of
// every thread uid and gid, with gid the only supplementary group when the
// process may set them. A process that was started with root among its ids
// loses it; DropIdentity then checks that it cannot get it back.
func DropIdentity(uid, gid int) error {
	ruid, euid, suid := unix.Getresuid()
	if ruid == 0 || euid == 0 || suid == 0 {
		if euid != 0 {
			// Root is still the real or saved id: take it back to set the
			// groups, then give it up for good.
			if err := syscall.Setresuid(-1, 0, -1); err != nil {
				return fmt.Errorf("setresuid(-1, 0, -1): %w", err)
			}
		}
		if err := syscall.Setgroups([]int{gid}); err != nil {
			return fmt.Errorf("setgroups(%d): %w", gid, err)
		}
	}
	if err := syscall.Setresgid(gid, gid, gid); err != nil {
		return fmt.Errorf("setresgid(%d): %w", gid, err)
	}
	if err := syscall.Setresuid(uid, uid, uid); err != nil {
		return fmt.Errorf("setresuid(%d): %w", uid, err)
	}
	return checkIdentity(uid, gid)
}

func checkIdentity(uid, gid int) error {
	ruid, euid, suid := unix.Getresuid()
	rgid, egid, sgid := unix.Getresgid()
	if ruid != uid || euid != uid || suid != uid || rgid != gid || egid != gid || sgid != gid {
		return fmt.Errorf("ids are %d/%d/%d and %d/%d/%d, not %d and %d", ruid, euid, suid, rgid, egid, sgid, uid, gid)
	}
	if uid != 0 && syscall.Setresuid(-1, 0, -1) == nil {
		return fmt.Errorf("the process could take root back")
	}
	return nil
}
