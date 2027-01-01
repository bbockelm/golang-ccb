//go:build linux

package jobproxy

// landlockNet reports whether Landlock refuses TCP connections here (ABI 4).
func landlockNet() bool {
	abi, err := landlockABI()
	return err == nil && abi >= 4
}
