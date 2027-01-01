//go:build linux && !amd64 && !arm64

package jobproxy

import (
	"fmt"
	"runtime"
)

// restrictSyscalls has no filter for this architecture; Landlock alone
// confines the child.
func restrictSyscalls() (string, error) {
	return "", fmt.Errorf("%w: no seccomp filter for %s", errNoSeccomp, runtime.GOARCH)
}
