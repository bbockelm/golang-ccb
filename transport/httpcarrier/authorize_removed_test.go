package httpcarrier

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// A session whose peer is authorized after the broker removed it -- the
// cedar handler authorizes the pipe just as the session expires or the
// client goes away -- counts nothing against the authorized-session budget:
// nothing would release it again.
func TestAuthorizeAfterRemoveCountsNothing(t *testing.T) {
	ts := startServer(t, serverOpts{authorizedBudget: 1 << 20})
	c := dial(t, ts, DialConfig{Hold: time.Second})
	s := ts.accept(t)
	cl := asClient(t, c)
	id := cl.sessURL[strings.LastIndex(cl.sessURL, "/")+1:]
	sess := ts.srv.lookup(id)
	if sess == nil {
		t.Fatal("no session")
	}
	// The broker side has written its handshake reply; it sits in sbuf
	// until the client acknowledges it.
	sess.p.mu.Lock()
	sess.p.sbuf = append(sess.p.sbuf, make([]byte, 8<<10)...)
	sess.p.mu.Unlock()

	ts.srv.remove(sess, errors.New("expired"))
	// The cedar handler, which read the command before the session went,
	// now authorizes the pipe.
	s.(interface{ Authorize() }).Authorize()

	if b := ts.srv.AuthorizedBytes(); b != 0 {
		t.Fatalf("%d bytes count against the authorized budget after the session was removed", b)
	}
}
