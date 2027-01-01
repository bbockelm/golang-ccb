//go:build !unix

package jobproxy

import (
	"context"
	"errors"
	"net"
	"os"
)

// ErrUnsupported reports a platform on which the proxy cannot hand a socket
// to a child.
var errUnsupported = errors.New("jobproxy: not available on this platform")

func writeFrame(*net.UnixConn, []byte, int) error { return errUnsupported }

type frameReader struct{}

func newFrameReader(*net.UnixConn) *frameReader       { return &frameReader{} }
func (*frameReader) next() (Frame, int, error)        { return Frame{}, -1, errUnsupported }
func (*frameReader) close()                           {}
func newSocketPair() (*net.UnixConn, *os.File, error) { return nil, nil, errUnsupported }
func waitReadable(context.Context, *os.File) error    { return errUnsupported }

// DropIdentity cannot change ids here.
func DropIdentity(int, int) error { return errUnsupported }

func descriptorLimit() int { return 0 }

func dropGroups() error { return nil }
