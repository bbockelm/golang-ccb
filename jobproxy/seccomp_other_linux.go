//go:build linux && !amd64 && !arm64

package jobproxy

import (
	"fmt"
	"runtime"
)

// seccompAvailable reports that there is no seccomp filter for this
// architecture, where Landlock alone is not enough for
// CCB_JOB_PROXY_REQUIRE_CONFINEMENT.
func seccompAvailable() error {
	return fmt.Errorf("%w: no seccomp filter for %s", ErrNoConfinement, runtime.GOARCH)
}

// restrictSyscalls is not called without a filter.
func restrictSyscalls() error { return seccompAvailable() }
