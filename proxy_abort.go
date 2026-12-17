package ccbserver

import (
	"errors"
	"io"
	"net"
	"sync"

	"github.com/bbockelm/golang-ccb/transport/carrier"
)

// relayAbort ends a relay whose one side broke, when the other side can be
// told so: a connection that was reset, or a carrier that was lost, must not
// look to the far peer like one that had finished. It is for relays with a
// carrier.Aborter at one end or both; others end as they always have.
type relayAbort struct {
	conns []net.Conn
	once  sync.Once
}

// newRelayAbort returns nil for a relay with no Aborter.
func newRelayAbort(conns ...net.Conn) *relayAbort {
	for _, c := range conns {
		if carrier.AborterOf(c) != nil {
			return &relayAbort{conns: conns}
		}
	}
	return nil
}

// abort breaks both connections, which ends whatever is blocked on them.
func (a *relayAbort) abort() {
	if a == nil {
		return
	}
	a.once.Do(func() {
		for _, c := range a.conns {
			if ab := carrier.AborterOf(c); ab != nil {
				ab.Abort()
				continue
			}
			if l, ok := c.(interface{ SetLinger(int) error }); ok {
				_ = l.SetLinger(0) // Close sends a reset
			}
			_ = c.Close()
		}
	})
}

// reader is r, whose failure breaks the relay. Its end does not, and nor does
// a failed write: a peer that closed may have sent its answer first, and that
// is still to be relayed.
func (a *relayAbort) reader(r io.Reader) io.Reader {
	if a == nil {
		return r
	}
	return abortingReader{r, a}
}

type abortingReader struct {
	r io.Reader
	a *relayAbort
}

func (r abortingReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		r.a.abort()
	}
	return n, err
}
