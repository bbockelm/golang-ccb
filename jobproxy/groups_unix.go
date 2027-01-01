//go:build unix

package jobproxy

import (
	"fmt"
	"syscall"
)

// dropGroups clears the process's supplementary groups, other than its own
// group id. A process without the privilege to set them keeps them, and
// dropGroups reports which.
func dropGroups() error {
	groups, err := syscall.Getgroups()
	if err != nil {
		return fmt.Errorf("getgroups: %w", err)
	}
	gid := syscall.Getegid()
	extra := false
	for _, g := range groups {
		extra = extra || g != gid
	}
	if !extra {
		return nil
	}
	if err := syscall.Setgroups([]int{gid}); err != nil {
		return fmt.Errorf("keeping supplementary groups %v: setgroups: %w", groups, err)
	}
	return nil
}
