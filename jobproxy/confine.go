package jobproxy

import "errors"

// ErrNoConfinement reports that the child cannot be confined here: no
// seccomp filter on Linux (a kernel without seccomp, or an architecture other
// than amd64 and arm64), and no Seatbelt or seccomp elsewhere.
var ErrNoConfinement = errors.New("neither the seccomp filter nor Seatbelt is available")

// seccompLogUnlisted, set by tests, makes a call that is not on the seccomp
// allowlist be allowed and logged (SECCOMP_RET_LOG) rather than refused: how
// the list is found.
var seccompLogUnlisted bool //nolint:unused // read on Linux amd64 and arm64 only
