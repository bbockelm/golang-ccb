//go:build unix && !linux && !darwin

package vpn

import "errors"

var errUnsupported = errors.New("jobs' networks need Linux")

func readNoWait(int, [][]byte) (int, error) { return 0, errUnsupported }
func writeNoWait(int, [][]byte) error       { return errUnsupported }
func openTun(int) (tun, error)              { return nil, errUnsupported }
func peerUID(syscallConner) (uint32, error) { return 0, errUnsupported }
