//go:build !linux

package main

import (
	"errors"
	"syscall"
)

func setCongestion(_ syscall.RawConn, name string) error {
	if name == "" {
		return nil
	}
	return errors.New("the congestion control is set only on Linux")
}
