//go:build unix

package ccbserver

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// lockASNDir takes an exclusive lock on dir's lock file without waiting, so
// that one process at a time downloads into dir. It returns errASNDirBusy
// if another holds it. Closing the file releases the lock.
func lockASNDir(dir string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(dir, asnLockFile), os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, errASNDirBusy
		}
		return nil, err
	}
	return f, nil
}

// checkASNDir refuses a download directory that is not a directory (a
// symbolic link included), that this process's user does not own, or that
// its group or others can write: whoever can write there chooses the
// prefix-to-AS table the broker classifies sources by.
func checkASNDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if perm := fi.Mode().Perm(); perm&0o022 != 0 {
		return fmt.Errorf("%s is writable by its group or others (mode %#o)", dir, perm)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%s is owned by uid %d, not by this process's uid %d", dir, st.Uid, os.Geteuid())
	}
	return nil
}
