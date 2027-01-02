//go:build unix

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// prepareFSDir makes dir ready for FS authentication, for a broker whose
// effective user id is brokerUID: a directory, not a symlink, owned by root
// or brokerUID, world-writable with the sticky bit, in a parent owned by
// root or brokerUID that group or others may write to only if it too is sticky. A
// missing dir is made in its parent. Everything is checked and changed
// through descriptors, not by path.
func prepareFSDir(dir string, brokerUID int) error {
	dir = filepath.Clean(dir)
	parent, base := filepath.Split(dir)
	if base == "" || base == "." || base == ".." {
		return fmt.Errorf("%s names no directory", dir)
	}
	pfd, err := unix.Open(parent, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("opening %s: %w", parent, err)
	}
	defer func() { _ = unix.Close(pfd) }()
	var st unix.Stat_t
	if err := unix.Fstat(pfd, &st); err != nil {
		return fmt.Errorf("%s: %w", parent, err)
	}
	if !ownedBy(&st, brokerUID) {
		return fmt.Errorf("%s is owned by user %d, not root or this broker", parent, st.Uid)
	}
	if st.Mode&0o022 != 0 && st.Mode&unix.S_ISVTX == 0 {
		return fmt.Errorf("%s may be written by group or others and has no sticky bit", parent)
	}
	const flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	fd, err := unix.Openat(pfd, base, flags, 0)
	if errors.Is(err, unix.ENOENT) {
		if err := unix.Mkdirat(pfd, base, 0o755); err != nil && !errors.Is(err, unix.EEXIST) {
			return fmt.Errorf("making %s: %w", dir, err)
		}
		fd, err = unix.Openat(pfd, base, flags, 0)
	}
	switch {
	case errors.Is(err, unix.ELOOP), errors.Is(err, unix.ENOTDIR):
		return fmt.Errorf("%s is not a directory", dir)
	case err != nil:
		return fmt.Errorf("opening %s: %w", dir, err)
	}
	defer func() { _ = unix.Close(fd) }()
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("%s: %w", dir, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if !ownedBy(&st, brokerUID) {
		return fmt.Errorf("%s is owned by user %d, not root or this broker", dir, st.Uid)
	}
	const want = unix.S_ISVTX | 0o777
	if st.Mode&want != want {
		if err := unix.Fchmod(fd, want); err != nil {
			return fmt.Errorf("%s must be world-writable with the sticky bit: %w", dir, err)
		}
	}
	return nil
}

func ownedBy(st *unix.Stat_t, uid int) bool {
	return st.Uid == 0 || int64(st.Uid) == int64(uid)
}

// brokerUID is the user id prepareFSDir takes as this broker's.
func brokerUID() int { return os.Geteuid() }
