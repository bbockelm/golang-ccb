package wtcarrier

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// admitted is what a pipe holds of its listener's limits.
type admitted struct {
	s      *Server
	ticket *wscarrier.PipeTicket
	source string
	since  time.Time
	// mustAuthorize is set when the listener takes no token, so that the pipe
	// counts among those not yet authorized until a command over it is.
	mustAuthorize bool

	authorized atomic.Bool
	open       atomic.Bool // counted among the server's sessions
	pipe       atomic.Pointer[Pipe]

	freeOnce  sync.Once
	closeOnce sync.Once
}

func (a *admitted) isAuthorized() bool { return a.authorized.Load() }

func (a *admitted) authorize() {
	if !a.authorized.CompareAndSwap(false, true) {
		return
	}
	a.free()
	a.ticket.Authorized()
}

// free gives back the pipe's place among those not yet authorized.
func (a *admitted) free() {
	a.freeOnce.Do(func() {
		a.s.adm.FreeUnauthorized()
		if a.mustAuthorize && a.open.Load() {
			a.s.adm.UnauthorizedSchedule.Held(a.held())
		}
	})
}

func (a *admitted) held() time.Duration { return a.s.adm.Now().Sub(a.since) }

// closed gives back everything. How long places were held is told only for a
// pipe that was opened, not for one refused after it was admitted.
func (a *admitted) closed() {
	a.closeOnce.Do(func() {
		a.s.adm.Release(a.source)
		if a.open.Load() {
			a.s.mu.Lock()
			a.s.sessions--
			a.s.mu.Unlock()
			a.s.adm.SessionHeld(a.source, a.held())
		}
		a.free()
		a.ticket.Done()
	})
}
