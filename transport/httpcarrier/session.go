package httpcarrier

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bbockelm/golang-ccb/transport/frame"
	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// ServerConfig configures the broker (outside CCB) side.
type ServerConfig struct {
	// Admission is what the handler shares with the listener it is mounted
	// on: the carrier path, the token check, session slots and the Accept
	// queue. wscarrier.ListenConfig.Mount supplies it.
	Admission wscarrier.Admission
	// MaxBody bounds a request body. Zero means DefaultAuthMaxBody when a
	// token is required and DefaultUnauthMaxBody when it is not.
	MaxBody int64
	// Window is this side's receive window (default DefaultWindow).
	Window int
	// Tight, if set, reports whether a session without a token offered now
	// to the peer at remote (a request's RemoteAddr) starts small: with
	// ConstrainedWindow and ConstrainedMaxBody (or the configured window and
	// body limit, if smaller), raised as usual once its peer is authorized.
	Tight func(remote string) bool
	// Logger receives session lifecycle events. Nil discards them.
	Logger *slog.Logger
	// MaxSessions caps the HTTPS carrier sessions held at once, within the
	// listener's own session limit (default DefaultMaxSessions). An HTTPS
	// session costs the broker more than a WebSocket pipe -- a request per
	// exchange, and the used-ID set behind the stateless SYN -- and is the
	// fallback for the few nodes that cannot upgrade.
	MaxSessions int

	// AuthorizedBudget is what the broker means the sessions whose peers are
	// authorized to hold together in their send and receive buffers. Up to
	// half of it, each gets the full window; from there to all of it, the
	// window each advertises shrinks in proportion, to MinAuthorizedWindow
	// (or the full window, if smaller) at the budget, and it grows back as
	// they hold less. A window never takes back room it gave. 0 means
	// DefaultAuthorizedBudget; a negative value turns it off.
	AuthorizedBudget int64

	// expirySlack overrides the package's expirySlack (tests).
	expirySlack time.Duration
}

// DefaultMaxSessions is ServerConfig.MaxSessions's default.
const DefaultMaxSessions = 512

// DefaultAuthorizedBudget is ServerConfig.AuthorizedBudget's default: a
// quarter of what DefaultMaxSessions sessions hold with full windows both
// ways, so a busy broker shrinks its windows well before it holds that.
const DefaultAuthorizedBudget = 1 << 30

// MinAuthorizedWindow is the least window an authorized session is shrunk
// to: a few round trips of a busy CEDAR session at a modest rate.
const MinAuthorizedWindow = 256 << 10

// authAccount counts the bytes authorized sessions hold. It never refuses.
type authAccount struct{ held *atomic.Int64 }

func (a authAccount) Reserve(n int) error { a.held.Add(int64(n)); return nil }
func (a authAccount) Release(n int)       { a.held.Add(-int64(n)) }

// The window and request-body limit of a session ServerConfig.Tight says
// starts small. A cedar handshake is a few KiB to a
// few tens of KiB in each direction, so it proceeds in a round trip or two.
const (
	ConstrainedWindow  = 64 << 10
	ConstrainedMaxBody = 64 << 10
)

// constrainedBit, set in the last random byte of a session ID, marks a
// session offered with the constrained window and body limit. The session's
// key covers the ID, so a client cannot change it.
const constrainedBit = 0x01

// constrainedID marks or clears the constrained bit in id.
func constrainedID(id *[sessionIDLen]byte, constrained bool) {
	if constrained {
		id[15] |= constrainedBit
	} else {
		id[15] &^= constrainedBit
	}
}

// Server serves the HTTPS carrier: SYN requests on the carrier path, and the
// requests of established sessions on <path>/<id>.
type Server struct {
	cfg         ServerConfig
	maxSessions int
	// sched spreads the Retry-After of refusals at maxSessions.
	sched   *wscarrier.Schedule
	path    string
	maxBody int64
	window  uint64
	// authMaxBody and authWindow are a session's once its peer is authorized;
	// maxBody and window are where a session without a token starts, and
	// smallMaxBody and smallWindow where it starts while memory is short.
	authMaxBody  int64
	authWindow   uint64
	smallMaxBody int64
	smallWindow  uint64
	log          *slog.Logger

	// authBudget is ServerConfig.AuthorizedBudget, resolved (0 is off), and
	// authHeld what authorized sessions hold.
	authBudget int64
	authHeld   atomic.Int64

	// secret derives each session's key from its ID. It is per process: a
	// broker that restarts no longer recognises the IDs it handed out, and
	// their clients redial.
	secret [32]byte

	mu       sync.Mutex
	sessions map[string]*session
	// used holds the IDs of sessions created, until each ID's expiry, so an ID
	// starts a session once.
	used *usedIDs
	// usedWaiting counts the first requests told to come back for a place in
	// a full used set, less those places freed since: each is told the time
	// the next one frees.
	usedWaiting int
	// starts limits how often each source starts sessions, so one source
	// cannot fill used.
	starts *sourceStarts
}

// Handler returns the server for cfg. It runs until cfg.Admission.Done is
// closed, which ends every session.
func Handler(cfg ServerConfig) *Server {
	s := &Server{
		cfg:      cfg,
		path:     strings.TrimSuffix(cfg.Admission.Path, "/"), // "" for a listener at the root
		maxBody:  cfg.MaxBody,
		window:   uint64(cfg.Window),
		log:      cfg.Logger,
		sessions: make(map[string]*session),
	}
	s.maxSessions = cfg.MaxSessions
	if s.maxSessions <= 0 {
		s.maxSessions = DefaultMaxSessions
	}
	s.used = newUsedIDs(usedIDLimit(s.maxSessions), time.Now())
	s.sched = wscarrier.NewReleaseSchedule(cfg.Admission.Now, s.maxSessions)
	s.starts = newSourceStarts(usedIDLimit(s.maxSessions))
	_, _ = rand.Read(s.secret[:])
	if cfg.Admission.Path == "" {
		s.path = wscarrier.DefaultPath
	}
	if s.maxBody <= 0 {
		s.maxBody = DefaultUnauthMaxBody
		if cfg.Admission.Verify != nil {
			s.maxBody = DefaultAuthMaxBody
		}
	}
	s.authMaxBody, s.authWindow = s.maxBody, s.window
	if cfg.MaxBody <= 0 {
		s.authMaxBody = DefaultAuthMaxBody
	}
	if cfg.Window <= 0 {
		s.authWindow = DefaultWindow
	}
	if s.window == 0 {
		// Unauthenticated sessions use the WebSocket carrier's read limit as
		// their window, as a WebSocket pipe does for one message.
		s.window = DefaultWindow
		if rl := cfg.Admission.ReadLimit; rl > 0 {
			s.window = uint64(rl)
		}
	}
	s.smallWindow = min(s.window, ConstrainedWindow)
	s.smallMaxBody = min(s.maxBody, ConstrainedMaxBody)
	switch {
	case cfg.AuthorizedBudget == 0:
		s.authBudget = DefaultAuthorizedBudget
	case cfg.AuthorizedBudget > 0:
		s.authBudget = cfg.AuthorizedBudget
	}
	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}
	go s.janitor()
	return s
}

// AuthorizedBytes is what the sessions whose peers are authorized hold in
// their buffers.
func (s *Server) AuthorizedBytes() int64 { return s.authHeld.Load() }

// AuthorizedWindow is the window an authorized session advertises now.
func (s *Server) AuthorizedWindow() uint64 { return s.authorizedWindow() }

// authorizedWindow is the window for authorized sessions: the full window
// while they hold no more than half of the budget, shrinking in proportion
// to MinAuthorizedWindow as they hold the rest.
func (s *Server) authorizedWindow() uint64 {
	full := s.authWindow
	if s.authBudget <= 0 {
		return full
	}
	floor := min(uint64(MinAuthorizedWindow), full)
	held, half := s.authHeld.Load(), s.authBudget/2
	switch {
	case held <= half:
		return full
	case held >= s.authBudget:
		return floor
	}
	frac := float64(held-half) / float64(s.authBudget-half)
	return full - uint64(frac*float64(full-floor))
}

// authorizedBudget is the budget an authorized session's buffers count
// against.
func (s *Server) authorizedBudget() wscarrier.Budget { return authAccount{&s.authHeld} }

// Sessions reports the number of sessions held.
func (s *Server) Sessions() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions)
}

// session is one client's pipe and its bookkeeping.
type session struct {
	id     string
	keyRaw [sessionKeyLen]byte
	key    string // hex; every request after the SYN must carry it
	p      *pipe
	source string
	srv    *Server

	mu       sync.Mutex
	lastSeen time.Time
	hold     time.Duration
	inflight int
	removed  bool
	pollGen  uint64
	pollCh   chan struct{} // closed when a newer poll supersedes the held one
	finSent  bool          // a poll response has carried the broker side's FIN
	// holdsUnauth: the session holds a place among those not yet authorized,
	// until its peer is authorized or it ends.
	holdsUnauth bool
	// ticket is the session's admission (Admission.Admit); never nil.
	ticket *wscarrier.PipeTicket
	// created is when the session was made, by its schedules' clock.
	created   time.Time
	removeErr error // why the session was removed, if not a clean close
}

// freeUnauthorized returns the session's place among those not yet
// authorized, once.
func (sess *session) freeUnauthorized() {
	sess.mu.Lock()
	held := sess.holdsUnauth
	sess.holdsUnauth = false
	sess.mu.Unlock()
	if free := sess.srv.cfg.Admission.FreeUnauthorized; held && free != nil {
		free()
		sess.srv.cfg.Admission.UnauthorizedSchedule.Held(sess.srv.now().Sub(sess.created))
	}
}

func (sess *session) markFinSent() {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	sess.finSent = true
}

func (sess *session) finWasSent() bool {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return sess.finSent
}

// removedBecause is why the session was removed, or nil if it was not, or
// was closed cleanly by both ends.
func (sess *session) removedBecause() error {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return sess.removeErr
}

// writeSlack bounds how long any one write of a response may take.
const writeSlack = 30 * time.Second

var (
	errSessionUnknown = errors.New("httpcarrier: unknown or expired session")
	errSessionExpired = errors.New("httpcarrier: session expired: no request from the client within its lifetime")
	errListenerClosed = errors.New("httpcarrier: listener closed")
)

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set(wscarrier.MarkerHeader, "1")
	// Every response gets a write deadline of its own. One left by an earlier
	// response on a kept-alive connection would otherwise apply to this one.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(writeSlack))
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		refuse(w, http.StatusMethodNotAllowed, "the HTTPS carrier takes POST")
		return
	}
	rest, ok := strings.CutPrefix(r.URL.Path, s.path)
	if !ok {
		refuse(w, http.StatusNotFound, "not a carrier path")
		return
	}
	rest = strings.Trim(rest, "/")
	if rest == "" {
		s.serveSYN(w, r)
		return
	}
	if strings.Contains(rest, "/") {
		refuse(w, http.StatusNotFound, "not a carrier path")
		return
	}
	s.serveSession(w, r, rest)
}

// refuse answers with status and an ERROR frame naming why.
func refuse(w http.ResponseWriter, status int, why string) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(errorFrame(why).AppendTo(nil))
}

// readBody reads a whole request body, bounded by the size limit. Once it is
// read the request's read deadline is lifted: a held poll outlives the
// server's ReadTimeout, which would otherwise cancel it.
func (s *Server) readBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			s.reject(r, wscarrier.RejectTooLarge)
			refuse(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("request body over %d bytes", limit))
		} else {
			refuse(w, http.StatusBadRequest, "reading the request body: "+err.Error())
		}
		return nil, false
	}
	_ = http.NewResponseController(w).SetReadDeadline(time.Time{})
	return body, true
}

// constrain reports whether a session offered now starts with the
// constrained window and body limit.
func (s *Server) constrain(remote string) bool {
	return s.cfg.Admission.Verify == nil && s.cfg.Tight != nil && s.cfg.Tight(remote)
}

// startLimits are the window and request-body limit a session starts with.
func (s *Server) startLimits(constrained bool) (uint64, int64) {
	if constrained {
		return s.smallWindow, s.smallMaxBody
	}
	return s.window, s.maxBody
}

func (s *Server) serveSYN(w http.ResponseWriter, r *http.Request) {
	// A peer the broker would refuse a session is refused its SYN, before
	// anything else is done for it.
	if screen := s.cfg.Admission.Screen; screen != nil {
		if err := screen(r.RemoteAddr); err != nil {
			wscarrier.SetRetryAfter(w.Header(), wscarrier.RetryAfterFor(s.cfg.Admission.UnauthorizedSchedule, err))
			refuse(w, http.StatusServiceUnavailable, "carrier session refused: "+err.Error())
			return
		}
	}
	body, ok := s.readBody(w, r, maxSynBody)
	if !ok {
		return
	}
	frames, err := decodeAll(body)
	if err != nil || len(frames) == 0 || frames[0].Type != frame.SYN {
		s.reject(r, wscarrier.RejectNotCarrier)
		refuse(w, http.StatusBadRequest, "a new session starts with a SYN")
		return
	}
	peer, err := decodeSyn(frames[0].Payload)
	if err != nil {
		s.reject(r, wscarrier.RejectNotCarrier)
		refuse(w, http.StatusBadRequest, err.Error())
		return
	}
	if peer.version == 0 {
		refuse(w, http.StatusBadRequest, "unsupported protocol version 0")
		return
	}
	if verify := s.cfg.Admission.Verify; verify != nil {
		token := wscarrier.BearerToken(r)
		if token == "" {
			s.reject(r, wscarrier.RejectNoToken)
			refuse(w, http.StatusUnauthorized, "missing bearer token")
			return
		}
		if _, err := verify(r.Context(), token); err != nil {
			s.reject(r, wscarrier.RejectBadToken)
			refuse(w, http.StatusUnauthorized, "unauthorized")
			return
		}
	}
	// The broker keeps no state for a session until its first request. The
	// answer carries an ID that holds its own expiry, and the session's key,
	// derived from the ID; the first request presents both, and only then is
	// a slot taken and the session made. A broker with no slot free says so
	// now, though, rather than at the first request.
	if avail := s.cfg.Admission.Available; avail != nil && !avail(wscarrier.SourceOf(r)) {
		wscarrier.SetRetryAfter(w.Header(), s.sessionRefused(wscarrier.SourceOf(r)))
		refuse(w, http.StatusServiceUnavailable, "too many carrier sessions")
		return
	}
	if s.Sessions() >= s.maxSessions {
		wscarrier.SetRetryAfter(w.Header(), s.sched.Refuse())
		refuse(w, http.StatusServiceUnavailable, "too many HTTPS carrier sessions")
		return
	}
	if wait, ok := s.startRoom(startSource(r), time.Now()); !ok {
		wscarrier.SetRetryAfter(w.Header(), wait)
		refuse(w, http.StatusServiceUnavailable, (&sourceBusyError{wait}).Error())
		return
	}
	id := newSessionID(time.Now().Add(sessionIDLifetime))
	constrained := s.constrain(r.RemoteAddr)
	constrainedID(&id, constrained)
	window, maxBody := s.startLimits(constrained)
	answer := synParams{version: protocolVersion, window: window, maxBody: uint32(maxBody), session: id, key: s.sessionKey(id[:])}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write((&frame.Frame{Type: frame.SYN, Payload: answer.encode()}).AppendTo(nil))
}

// now is the listener's clock.
func (s *Server) now() time.Time {
	if s.cfg.Admission.Now != nil {
		return s.cfg.Admission.Now()
	}
	return time.Now()
}

// sessionRefused is the Retry-After for a peer at source refused a session
// slot.
func (s *Server) sessionRefused(source string) time.Duration {
	if f := s.cfg.Admission.SessionRefused; f != nil {
		return f(source)
	}
	return wscarrier.DefaultRetryAfter
}

// reject reports a request refused for its credential or its form.
func (s *Server) reject(r *http.Request, why wscarrier.Rejection) {
	if f := s.cfg.Admission.Rejected; f != nil {
		f(r.RemoteAddr, why)
	}
}

// usedFullWait is the Retry-After for a first request refused because the
// used set is full: the time the next place in it frees, after those already
// promised. The caller holds s.mu.
func (s *Server) usedFullWait(now time.Time) time.Duration {
	s.usedWaiting++
	return s.used.untilFreed(now, s.usedWaiting)
}

// newSessionID returns a session ID that expires at expiry: 16 random bytes,
// then the expiry in Unix seconds. The last random byte's low bit is
// constrainedBit.
func newSessionID(expiry time.Time) [sessionIDLen]byte {
	var id [sessionIDLen]byte
	_, _ = rand.Read(id[:16])
	binary.BigEndian.PutUint64(id[16:], uint64(expiry.Unix()))
	return id
}

// idExpiry is when a session ID stops being able to start a session.
func idExpiry(id []byte) time.Time {
	return time.Unix(int64(binary.BigEndian.Uint64(id[16:sessionIDLen])), 0)
}

// sessionKey is the key for the session with ID id: an HMAC of the ID under
// the broker's secret, so the ID and key together show the broker issued the
// ID, expiry included.
func (s *Server) sessionKey(id []byte) [sessionKeyLen]byte {
	mac := hmac.New(sha256.New, s.secret[:])
	mac.Write([]byte("key"))
	mac.Write(id)
	var k [sessionKeyLen]byte
	copy(k[:], mac.Sum(nil))
	return k
}

// errBusy is a first request that found no session slot free, and
// errBusyUnauth one that found the sessions not yet authorized at their
// limit.
var (
	errBusy       = errors.New("httpcarrier: no carrier session slot is free")
	errBusyHTTPS  = errors.New("httpcarrier: too many HTTPS carrier sessions")
	errBusyUnauth = errors.New("httpcarrier: too many carrier sessions not yet authorized")
)

// usedFullError is a first request refused because the used-ID set is full:
// a session can start once the earliest IDs in it expire, in wait.
type usedFullError struct{ wait time.Duration }

func (e *usedFullError) Error() string {
	return "httpcarrier: too many sessions started lately; one can start in " + e.wait.String()
}
func (e *usedFullError) RetryAfter() time.Duration { return e.wait }

// sourceBusyError is a first request from a source that has started as many
// sessions as it may for now (sourceStarts); it may try again in wait.
type sourceBusyError struct{ wait time.Duration }

func (e *sourceBusyError) Error() string {
	return "too many new HTTPS carrier sessions from this address"
}
func (e *sourceBusyError) RetryAfter() time.Duration { return e.wait }

// startRoom reports whether src may start a session at now, and if not, the
// Retry-After it is told.
func (s *Server) startRoom(src string, now time.Time) (time.Duration, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.starts.room(src, now) {
		return 0, true
	}
	return s.starts.refuse(src, now), false
}

// refusedError is a first request Admission.Admit refused.
type refusedError struct{ err error }

func (e *refusedError) Error() string { return "carrier session refused: " + e.err.Error() }
func (e *refusedError) Unwrap() error { return e.err }

// create makes the session for ID id at its first request, whose key has
// been checked: if the ID has not expired and has not started a session
// before, it takes a slot, records the session, and hands its pipe to Accept.
// A concurrent first request for the same ID gets the same session. It
// returns errSessionUnknown for an expired or used ID and errBusy when no
// slot is free.
func (s *Server) create(id string, raw []byte, key [sessionKeyLen]byte, r *http.Request) (*session, error) {
	expiry := idExpiry(raw)
	now := time.Now()
	if now.After(expiry) || expiry.Sub(now) > sessionIDLifetime+time.Second {
		// Expired, or expiring further ahead than an ID issued now would:
		// issued before the clock stepped back, and possibly forgotten by
		// the used set since.
		return nil, errSessionUnknown
	}
	select {
	case <-s.cfg.Admission.Done:
		return nil, errSessionUnknown // the listener has closed: no new sessions
	default:
	}
	source := wscarrier.SourceOf(r)
	starter := startSource(r)
	s.mu.Lock()
	if sess := s.sessions[id]; sess != nil {
		s.mu.Unlock()
		return sess, nil
	}
	if s.used.has(id) || s.used.pruned(expiry) {
		s.mu.Unlock()
		return nil, errSessionUnknown
	}
	if s.used.full() {
		wait := s.usedFullWait(now)
		s.mu.Unlock()
		return nil, &usedFullError{wait} // until some used IDs expire
	}
	if !s.starts.room(starter, now) {
		wait := s.starts.refuse(starter, now)
		s.mu.Unlock()
		return nil, &sourceBusyError{wait}
	}
	s.mu.Unlock()
	// Admission runs once per session, at its first request, and outside the
	// lock: it may log or journal.
	ticket, err := wscarrier.AdmitPipe(s.cfg.Admission.Admit, r.RemoteAddr)
	if err != nil {
		return nil, &refusedError{err}
	}
	s.mu.Lock()
	if sess := s.sessions[id]; sess != nil {
		// A concurrent first request made it meanwhile.
		s.mu.Unlock()
		ticket.Done()
		return sess, nil
	}
	if s.used.has(id) || s.used.pruned(expiry) {
		s.mu.Unlock()
		ticket.Done()
		return nil, errSessionUnknown
	}
	if s.used.full() {
		wait := s.usedFullWait(now)
		s.mu.Unlock()
		ticket.Done()
		return nil, &usedFullError{wait}
	}
	if !s.starts.room(starter, now) {
		wait := s.starts.refuse(starter, now)
		s.mu.Unlock()
		ticket.Done()
		return nil, &sourceBusyError{wait}
	}
	if len(s.sessions) >= s.maxSessions {
		s.mu.Unlock()
		ticket.Done()
		return nil, errBusyHTTPS
	}
	if !s.cfg.Admission.Acquire(source) {
		s.mu.Unlock()
		ticket.Done()
		return nil, errBusy
	}
	if hold := s.cfg.Admission.HoldUnauthorized; s.cfg.Admission.Verify == nil && hold != nil && !hold() {
		// Too many sessions whose peers are not yet authorized: wait for some
		// to be, or to go.
		s.cfg.Admission.Release(source)
		s.mu.Unlock()
		ticket.Done()
		return nil, errBusyUnauth
	}
	// Past every refusal: the session is made.
	ticket.Established()
	sess := &session{
		id:       id,
		keyRaw:   key,
		key:      hex.EncodeToString(key[:]),
		source:   source,
		srv:      s,
		lastSeen: time.Now(),
		created:  s.now(),
		pollCh:   make(chan struct{}),
		ticket:   ticket,
	}
	var local net.Addr = sessionAddr{s.path}
	if a, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		local = a
	}
	// The client's receive limit arrives with every request it makes, this one
	// included; until it is applied nothing is sent.
	window, maxBody := s.startLimits(s.cfg.Admission.Verify == nil && raw[15]&constrainedBit != 0)
	sess.p = newPipe(window, 0, local, remoteAddr(r))
	sess.p.bodyLimit = uint32(maxBody)
	sess.p.onClose = sess.closedLocally
	sess.p.ticket = ticket
	if s.cfg.Admission.Verify != nil {
		// A verified token: authorized from the start.
		sess.p.authorized.Store(true)
		sess.p.lift(s.authWindow, uint32(s.authMaxBody))
		sess.p.useBudget(s.authorizedBudget(), s.authorizedWindow)
		ticket.Authorized()
	} else {
		sess.holdsUnauth = true
		sess.p.budget = ticket
		sess.p.onAuthorize = func() {
			sess.p.lift(s.authWindow, uint32(s.authMaxBody))
			sess.p.useBudget(s.authorizedBudget(), s.authorizedWindow)
			sess.freeUnauthorized()
			ticket.Authorized()
		}
	}
	s.sessions[id] = sess
	s.used.add(id, expiry)
	s.starts.take(starter, now)
	s.mu.Unlock()
	go func() {
		if err := s.cfg.Admission.Deliver(context.Background(), sess.p); err != nil {
			s.remove(sess, err)
		}
	}()
	return sess, nil
}

// remoteAddr is the client's address as a net.Addr, for the pipe's RemoteAddr.
func remoteAddr(r *http.Request) net.Addr {
	if ap, err := net.ResolveTCPAddr("tcp", r.RemoteAddr); err == nil {
		return ap
	}
	return sessionAddr{r.RemoteAddr}
}

func (s *Server) lookup(id string) *session {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessions[id]
}

// admit finds the session a request is for, or makes it at its first request,
// checking the request's key. It returns the session and any leading KEY frame
// it read from body; when ok is false it has already answered.
func (s *Server) admit(w http.ResponseWriter, r *http.Request, id string, body io.Reader) (sess *session, lead []byte, ok bool) {
	unknown := func() { refuse(w, http.StatusNotFound, "unknown or expired session") }
	// Session IDs are lowercase hex, exactly as the broker issued them: the
	// maps are keyed by that spelling, so any other spelling of the same bytes
	// is not the ID.
	raw, err := hex.DecodeString(id)
	wellFormed := err == nil && len(raw) == sessionIDLen && hex.EncodeToString(raw) == id
	sess = s.lookup(id)
	var key [sessionKeyLen]byte
	switch {
	case sess != nil:
		key = sess.keyRaw
	case wellFormed:
		key = s.sessionKey(raw) // a session's first request
	}
	known := sess != nil || wellFormed
	// The session's key comes in KeyHeader and, for a path that drops headers
	// it does not know, in a KEY frame leading the body. Without it in the
	// header, the broker reads only that leading frame -- for any ID, live,
	// new or unknown -- and answers as for a session that does not exist
	// unless it carries the key. A request without the key touches nothing.
	headerOK := known && subtle.ConstantTimeCompare([]byte(r.Header.Get(KeyHeader)), []byte(hex.EncodeToString(key[:]))) == 1
	if !headerOK {
		lead = make([]byte, keyFrameLen)
		if _, err := io.ReadFull(body, lead); err != nil {
			unknown()
			return nil, nil, false
		}
		f, n, err := frame.Decode(lead)
		if err != nil || n != keyFrameLen || f.Type != frame.KEY || !known ||
			subtle.ConstantTimeCompare(f.Payload, key[:]) != 1 {
			unknown()
			return nil, nil, false
		}
	}
	if sess == nil {
		if sess, err = s.create(id, raw, key, r); err != nil {
			var refused *refusedError
			switch {
			case errors.As(err, &refused):
				wscarrier.SetRetryAfter(w.Header(), wscarrier.RetryAfterFor(s.cfg.Admission.UnauthorizedSchedule, err))
				refuse(w, http.StatusServiceUnavailable, err.Error())
			case errors.As(err, new(*usedFullError)):
				wscarrier.SetRetryAfter(w.Header(), wscarrier.RetryAfterOf(err))
				refuse(w, http.StatusServiceUnavailable, err.Error())
			case errors.Is(err, errBusyUnauth):
				wscarrier.SetRetryAfter(w.Header(), s.cfg.Admission.UnauthorizedSchedule.Refuse())
				refuse(w, http.StatusServiceUnavailable, "too many carrier sessions not yet authorized")
			case errors.Is(err, errBusyHTTPS):
				wscarrier.SetRetryAfter(w.Header(), s.sched.Refuse())
				refuse(w, http.StatusServiceUnavailable, err.Error())
			case errors.Is(err, errBusy):
				wscarrier.SetRetryAfter(w.Header(), s.sessionRefused(wscarrier.SourceOf(r)))
				refuse(w, http.StatusServiceUnavailable, "too many carrier sessions")
			case errors.As(err, new(*sourceBusyError)):
				wscarrier.SetRetryAfter(w.Header(), wscarrier.RetryAfterOf(err))
				refuse(w, http.StatusServiceUnavailable, err.Error())
			default:
				unknown()
			}
			return nil, nil, false
		}
	}
	return sess, lead, true
}

func (s *Server) serveSession(w http.ResponseWriter, r *http.Request, id string) {
	sess, lead, ok := s.admit(w, r, id, r.Body)
	if !ok {
		return
	}
	// The request carries the key. It keeps the session from expiring from
	// here on, while the rest of its body arrives.
	sess.begin()
	defer sess.end()
	limit := sess.p.requestLimit()
	var body io.Reader = http.MaxBytesReader(w, r.Body, max(limit-int64(len(lead)), 0))
	unauthorized := !sess.p.Authorized()
	var held *heldReader
	if unauthorized {
		// The body counts against the session's budget while it is held.
		held = &heldReader{r: body, b: sess.ticket}
		body = held
		defer held.release()
	}
	rest, err := io.ReadAll(body)
	if err != nil {
		var mbe *http.MaxBytesError
		switch {
		case errors.As(err, &mbe):
			if unauthorized {
				s.reject(r, wscarrier.RejectTooLarge)
			}
			refuse(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("request body over %d bytes", limit))
		case held != nil && held.refused != nil:
			s.refuseHeld(w, sess, held.refused)
		default:
			refuse(w, http.StatusBadRequest, "reading the request body: "+err.Error())
		}
		return
	}
	// The read deadline is lifted only now: a held poll outlives the server's
	// ReadTimeout, which would otherwise cancel it.
	_ = http.NewResponseController(w).SetReadDeadline(time.Time{})
	frames, err := decodeAll(append(lead, rest...))
	if err != nil {
		refuse(w, http.StatusBadRequest, "malformed request body: "+err.Error())
		return
	}

	var poll *pollParams
	var buffered bool
	for _, f := range frames {
		switch f.Type {
		case frame.DATA:
			if err := sess.p.onData(f.DataOff, f.Payload); err != nil {
				s.refuseHeld(w, sess, err)
				return
			}
		case frame.ACK, frame.POLL:
			var a ackParams
			if f.Type == frame.ACK {
				a, err = decodeAck(f.Payload)
			} else {
				var pp pollParams
				pp, err = decodePoll(f.Payload)
				poll, buffered, a = &pp, f.Flags&pollBuffered != 0, pp.ack
			}
			if err == nil {
				err = sess.p.onAck(a)
			}
			if err != nil {
				refuse(w, http.StatusBadRequest, err.Error())
				s.remove(sess, err)
				return
			}
		case frame.FIN:
			sess.p.onFin(f.DataOff)
		case frame.Error:
			err := fmt.Errorf("httpcarrier: the client ended the session: %s", f.Payload)
			sess.p.fail(err)
			s.remove(sess, err)
			refuse(w, http.StatusOK, "session ended")
			return
		case frame.Heartbeat, frame.KEY:
		default:
			refuse(w, http.StatusBadRequest, fmt.Sprintf("unexpected %s frame in a session", f.Type))
			return
		}
	}
	// The body is applied: a held poll below does not hold it.
	held.release()
	if sess.p.finished() && sess.p.isClosed() {
		// Both ends are done; nothing more will be sent either way.
		s.remove(sess, net.ErrClosed)
	}

	if done, finOff := sess.p.drained(); poll != nil && done && sess.finWasSent() {
		// The broker side closed, its FIN went out, and the client has
		// acknowledged everything before it: answer with the FIN once more and
		// end the session, rather than holding its slot until expiry.
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		body := (&frame.Frame{Type: frame.FIN, DataOff: finOff}).AppendTo(nil)
		_, _ = w.Write(sess.p.ackState().frame().AppendTo(body))
		s.remove(sess, net.ErrClosed)
		return
	}
	if poll == nil {
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(sess.p.ackState().frame().AppendTo(nil))
		return
	}
	s.servePoll(w, r, sess, *poll, buffered)
}

// refuseHeld answers a request whose bytes the session's budget refused.
// Refused for capacity (wscarrier.Busy), the client is told to retry at a
// time on the listener's schedule for pipes not yet authorized; the session
// stays. Refused because the
// session's source holds all it may, the session ends.
func (s *Server) refuseHeld(w http.ResponseWriter, sess *session, err error) {
	if wscarrier.Busy(err) {
		wscarrier.SetRetryAfter(w.Header(), s.cfg.Admission.UnauthorizedSchedule.Refuse())
		refuse(w, http.StatusServiceUnavailable, "carrier session refused: "+err.Error())
		return
	}
	s.remove(sess, fmt.Errorf("httpcarrier: carrier session ended: %w", err))
	wscarrier.SetRetryAfter(w.Header(), wscarrier.RetryAfterOf(err))
	refuse(w, http.StatusServiceUnavailable, "carrier session ended: "+err.Error())
}

// heldReader reserves what it reads from a budget, until release.
type heldReader struct {
	r       io.Reader
	b       wscarrier.Budget
	n       int
	refused error // the budget's refusal, which ended the read
}

func (h *heldReader) Read(p []byte) (int, error) {
	n, err := h.r.Read(p)
	if n > 0 {
		if rerr := h.b.Reserve(n); rerr != nil {
			h.refused = rerr
			return 0, rerr
		}
		h.n += n
	}
	return n, err
}

// release returns what the reader reserved, once.
func (h *heldReader) release() {
	if h != nil {
		h.b.Release(h.n)
		h.n = 0
	}
}

// servePoll answers a poll from the client's received offset (go-back-N: a
// response the path lost is simply sent again), holding it until there is
// something to send or the hold time runs out.
//
// A streamed response (the default) writes and flushes each frame as it is
// ready, beginning with a HEARTBEAT so the client can tell a path that passes
// it through from one that buffers. It ends at the hold time even while data
// is flowing, or after maxResponse bytes of data, so that on a slow link it
// still ends well before either side gives up on it. A buffered response ends
// as soon as it has anything to say.
func (s *Server) servePoll(w http.ResponseWriter, r *http.Request, sess *session, poll pollParams, buffered bool) {
	hold := min(max(poll.hold, 100*time.Millisecond), MaxHold)
	gen, superseded := sess.beginPoll(hold)

	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no") // nginx: do not buffer this response
	pw := &pollWriter{w: w, rc: http.NewResponseController(w), sess: sess, buffered: buffered,
		cursor: poll.ack.recvd, deadline: time.Now().Add(hold)}
	w.WriteHeader(http.StatusOK)

	if !buffered {
		pw.add(heartbeatFrame())
	}
	ack := sess.p.ackState()
	pw.add(ack.frame())
	if !buffered && !pw.flush() {
		return
	}
	toldLimit := ack.limit

	timer := time.NewTimer(hold)
	defer timer.Stop()
	// A streamed response carries a HEARTBEAT as often as the client asked,
	// which is how it tells a quiet poll from one the path is holding back.
	var beat <-chan time.Time
	if !buffered && poll.beat > 0 {
		t := time.NewTicker(max(poll.beat, minBeat))
		defer t.Stop()
		beat = t.C
	}
	for {
		ch := sess.p.wait()
		if sess.supersededBy(gen) {
			if err := sess.removedBecause(); err != nil {
				// Tell the client why, so it stops rather than retrying
				// against a session that is gone.
				pw.fail(err)
				return
			}
			break
		}
		progress, ok := pw.gather()
		if !ok {
			return
		}
		if a := sess.p.ackState(); a.limit-toldLimit >= s.window/4 {
			pw.add(a.frame())
			toldLimit = a.limit
			progress = true
		}
		if err := sess.p.failure(); err != nil {
			pw.fail(err)
			return
		}
		if progress {
			if !pw.flush() {
				return
			}
			if pw.done() {
				break
			}
			continue
		}
		select {
		case <-ch:
			continue
		case <-beat:
			pw.add(heartbeatFrame())
			if !pw.flush() {
				return
			}
			continue
		case <-superseded:
			continue // the check at the top says why
		case <-timer.C:
		case <-r.Context().Done():
			return
		case <-s.cfg.Admission.Done:
			pw.fail(errListenerClosed)
			return
		}
		break
	}
	pw.add(sess.p.ackState().frame())
	_ = pw.flush()
}

// pollWriter is one poll response being written.
type pollWriter struct {
	w        http.ResponseWriter
	rc       *http.ResponseController
	sess     *session
	buffered bool
	buf      []byte
	cursor   uint64 // the next downstream offset to send
	written  int    // data bytes sent in this response
	finSent  bool
	deadline time.Time // the end of the hold
}

func (pw *pollWriter) add(f *frame.Frame) { pw.buf = f.AppendTo(pw.buf) }

// flush writes what has been added. A client that stops reading must not pin
// the handler, and with it the session, forever; one that keeps reading is
// never cut.
func (pw *pollWriter) flush() bool {
	_ = pw.rc.SetWriteDeadline(time.Now().Add(writeSlack))
	if len(pw.buf) > 0 {
		if _, err := pw.w.Write(pw.buf); err != nil {
			return false
		}
		pw.buf = pw.buf[:0]
	}
	return pw.rc.Flush() == nil
}

// fail ends the response with an ERROR frame naming err.
func (pw *pollWriter) fail(err error) {
	pw.add(errorFrame(err.Error()))
	_ = pw.flush()
}

// gather adds the data there is to send, up to the response cap, and the FIN
// after it. A streamed response flushes each chunk as it goes and stops at
// the hold; a buffered one gathers everything there is. It reports whether
// it added anything, and false for ok if a write failed.
func (pw *pollWriter) gather() (progress, ok bool) {
	for pw.written < maxResponse && !pw.finSent {
		out := pw.sess.p.sendable(pw.cursor, min(chunk, maxResponse-pw.written))
		if len(out.data) > 0 {
			pw.add(&frame.Frame{Type: frame.DATA, DataOff: out.start, Payload: out.data})
			pw.cursor = out.start + uint64(len(out.data))
			pw.written += len(out.data)
			progress = true
		}
		if out.fin {
			pw.add(&frame.Frame{Type: frame.FIN, DataOff: out.finOff})
			pw.finSent, progress = true, true
			pw.sess.markFinSent()
		}
		if len(out.data) == 0 {
			break
		}
		if !pw.buffered {
			if !pw.flush() {
				return progress, false
			}
			if !time.Now().Before(pw.deadline) {
				break
			}
		}
	}
	return progress, true
}

// done reports whether the response should end after what it has sent.
func (pw *pollWriter) done() bool {
	return pw.buffered || pw.written >= maxResponse || pw.finSent || !time.Now().Before(pw.deadline)
}

// begin and end bracket a request, which keeps the session from expiring
// while one is in progress.
func (sess *session) begin() {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	sess.inflight++
	sess.lastSeen = time.Now()
}

func (sess *session) end() {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	sess.inflight--
	sess.lastSeen = time.Now()
}

// beginPoll makes this poll the session's current one, ending any poll still
// held: a client that gave up on a poll (one a proxy is still holding, say)
// has sent this one instead.
func (sess *session) beginPoll(hold time.Duration) (uint64, <-chan struct{}) {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	sess.hold = hold
	sess.pollGen++
	close(sess.pollCh)
	sess.pollCh = make(chan struct{})
	return sess.pollGen, sess.pollCh
}

func (sess *session) supersededBy(gen uint64) bool {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	return sess.pollGen != gen
}

// closedLocally runs when the broker side closes the pipe. Buffered data and a
// FIN still go out in the next poll response; the session ends when the
// client's own FIN arrives, or when it expires.
func (sess *session) closedLocally() {
	// Closed before its peer was authorized -- its probation ran out, say --
	// the session never will be: its place among those not yet authorized is
	// free from now, and so is what its admission holds.
	sess.freeUnauthorized()
	sess.ticket.Done()
	if sess.p.finished() {
		sess.srv.remove(sess, net.ErrClosed)
	}
}

// expired reports whether the session has gone unused past its lifetime:
// twice its hold time plus slack.
func (sess *session) expired(now time.Time) bool {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.inflight > 0 {
		return false
	}
	hold := sess.hold
	if hold == 0 {
		hold = DefaultHold
	}
	return now.Sub(sess.lastSeen) > 2*hold+sess.srv.idleSlack()
}

// idleSlack is what a confirmed session's idle lifetime adds to twice its
// hold time.
func (s *Server) idleSlack() time.Duration {
	if s.cfg.expirySlack > 0 {
		return s.cfg.expirySlack
	}
	return expirySlack
}

// remove ends a session: its pipe fails with err (a no-op if it already
// ended), any held poll ends, and its admission slot is returned.
func (s *Server) remove(sess *session, err error) {
	s.mu.Lock()
	if s.sessions[sess.id] == sess {
		delete(s.sessions, sess.id)
	}
	s.mu.Unlock()
	clean := errors.Is(err, net.ErrClosed)
	sess.mu.Lock()
	already := sess.removed
	sess.removed = true
	if !already && !clean {
		sess.removeErr = err
	}
	if !already {
		sess.pollGen++
		close(sess.pollCh)
		sess.pollCh = make(chan struct{})
	}
	sess.mu.Unlock()
	if already {
		return
	}
	if !clean {
		sess.p.fail(err)
	}
	sess.p.dropBudget()
	sess.freeUnauthorized()
	s.cfg.Admission.Release(sess.source)
	if held := s.cfg.Admission.SessionHeld; held != nil {
		held(sess.source, s.now().Sub(sess.created))
	}
	s.sched.Held(s.now().Sub(sess.created))
	sess.ticket.Done()
	s.log.Debug("carrier session ended", "session", sess.id[:8], "source", sess.source, "reason", err)
}

// janitor expires idle sessions, and ends them all when the listener closes.
func (s *Server) janitor() {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-s.cfg.Admission.Done:
			s.mu.Lock()
			all := make([]*session, 0, len(s.sessions))
			for _, sess := range s.sessions {
				all = append(all, sess)
			}
			s.mu.Unlock()
			for _, sess := range all {
				s.remove(sess, errListenerClosed)
			}
			return
		case now := <-t.C:
			s.mu.Lock()
			var stale []*session
			for _, sess := range s.sessions {
				if sess.expired(now) {
					stale = append(stale, sess)
				}
			}
			freed := s.used.prune(now)
			s.usedWaiting = max(s.usedWaiting-freed, 0)
			s.used.prune(now)
			s.starts.sweep(now)
			s.mu.Unlock()
			for _, sess := range stale {
				s.remove(sess, errSessionExpired)
			}
		}
	}
}
