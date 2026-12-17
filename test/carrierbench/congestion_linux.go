package main

import "syscall"

// setCongestion gives a listening socket, and so what it accepts, a congestion
// control other than the system's.
func setCongestion(c syscall.RawConn, name string) error {
	if name == "" {
		return nil
	}
	var serr error
	if err := c.Control(func(fd uintptr) {
		serr = syscall.SetsockoptString(int(fd), syscall.IPPROTO_TCP, syscall.TCP_CONGESTION, name)
	}); err != nil {
		return err
	}
	return serr
}
