//go:build !linux || (!amd64 && !arm64)

package jobproxy

import "testing"

func syscallProbe() map[string]string { return nil }

func fastOpenSetUp() func(string) map[string]string {
	return func(string) map[string]string { return nil }
}

func checkSyscallProbe(*testing.T, map[string]string) {}
