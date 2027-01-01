//go:build !linux

package jobproxy

func landlockNet() bool { return false }
