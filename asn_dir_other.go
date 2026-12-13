//go:build !unix

package ccbserver

import (
	"fmt"
	"os"
	"path/filepath"
)

// lockASNDir opens dir's lock file. Without flock, it does not exclude
// another process.
func lockASNDir(dir string) (*os.File, error) {
	return os.OpenFile(filepath.Join(dir, asnLockFile), os.O_RDWR|os.O_CREATE, 0o644)
}

// checkASNDir refuses a download directory that is not a directory.
func checkASNDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	return nil
}
