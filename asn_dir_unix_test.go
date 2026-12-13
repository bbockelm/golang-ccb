//go:build unix

package ccbserver

import (
	"os"
	"syscall"
	"testing"
)

// TestASNDownloadDirUmask: a download directory the broker creates is not
// left writable by its group, whatever the umask.
func TestASNDownloadDirUmask(t *testing.T) {
	old := syscall.Umask(0o002)
	f := newDLFixture(t)
	err := f.downloader().prepareDir()
	syscall.Umask(old)
	fi, serr := os.Stat(f.dir)
	if err != nil || serr != nil || fi.Mode().Perm() != 0o755 {
		t.Errorf("a directory created under umask 002: %v %v %v", err, serr, fi.Mode())
	}
}
