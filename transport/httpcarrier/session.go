package httpcarrier

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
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
	// Logger receives session lifecycle events. Nil discards them.
	Logger *slog.Logger

	// expirySlack overrides the package's expirySlack (tests).
	expirySlack time.Duration
}

// Server serves the HTTPS carrier: SYN requests on the carrier path, and the
// requests of established sessions on <path>/<id>.
type Server struct {
	cfg     ServerConfig
	path    string
	maxBody int64
	window  uint64
	log     *slog.Logger

	mu       sync.Mutex
	sessions map[string]*session

	// unconfirmed counts sessions between their SYN and their first request.
	unconfirmed atomic.Int64

	// Sessions not yet in use that were opened without a token have a limit
	// of their own; see pendingLimit.
	pendMu     sync.Mutex
	pending    int
	pendingMax int
}

// pendingLimit sizes the limit on sessions not yet in use that were opened
// without a token: a quarter of the listener's session limit (at least 64). A
// node's first request follows its SYN within a round trip, so this bounds
// the rate at which sessions are opened rather than how many there are.
// Sessions opened with a verified token are bounded only by the listener's
// session limit, and every session, in use or not, counts against
// CCB_CARRIER_MAX_PER_SOURCE when that is set.
func pendingLimit(maxSessions int) int { return max(64, maxSessions/4) }

// reserve takes a place among the sessions not yet in use opened without a
// token, reporting whether one was free.
func (s *Server) reserve() bool {
	s.pendMu.Lock()
	defer s.pendMu.Unlock()
	if s.pending >= s.pendingMax {
		return false
	}
	s.pending++
	return true
}

func (s *Server) unreserve() {
	s.pendMu.Lock()
	defer s.pendMu.Unlock()
	s.pending--
}

// Unconfirmed reports the number of sessions not yet in use: answered SYNs
// with no request since.
func (s *Server) Unconfirmed() int { return int(s.unconfirmed.Load()) }

// Handler returns the server for cfg. It runs until cfg.Admission.Done is
// closed, which ends every session.
func Handler(cfg ServerConfig) *Server {
	s := &Server{
		cfg:        cfg,
		path:       strings.TrimSuffix(cfg.Admission.Path, "/"), // "" for a listener at the root
		maxBody:    cfg.MaxBody,
		window:     uint64(cfg.Window),
		log:        cfg.Logger,
		sessions:   make(map[string]*session),
		pendingMax: pendingLimit(cfg.Admission.MaxSessions),
	}
	if cfg.Admission.Path == "" {
		s.path = wscarrier.DefaultPath
	}
	if s.maxBody <= 0 {
		s.maxBody = DefaultUnauthMaxBody
		if cfg.Admission.Verify != nil {
			s.maxBody = DefaultAuthMaxBody
		}
	}
	if s.window == 0 {
		// Unauthenticated sessions use the WebSocket carrier's read limit as
		// their window, as a WebSocket pipe does for one message.
		s.window = DefaultWindow
		if rl := cfg.Admission.ReadLimit; rl > 0 {
			s.window = uint64(rl)
		}
	}
	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}
	go s.janitor()
	return s
}

// Sessions reports the number of sessions held, confirmed or not.
func (s *Server) Sessions() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions)
}

// session is one client's pipe and its bookkeeping.
type session struct {
	id      string
	limited bool // counted among the sessions not yet in use opened without a token
	keyRaw  [sessionKeyLen]byte
	key     string // hex; every request after the SYN must carry it
	p       *pipe
	source  string
	srv     *Server

	mu        sync.Mutex
	lastSeen  time.Time
	hold      time.Duration
	inflight  int
	confirmed bool
	removed   bool
	pollGen   uint64
	pollCh    chan struct{} // closed when a newer poll supersedes the held one
	finSent   bool          // a poll response has carried the broker side's FIN
	removeErr error         // why the session was removed, if not a clean close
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
			refuse(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("request body over %d bytes", limit))
		} else {
			refuse(w, http.StatusBadRequest, "reading the request body: "+err.Error())
		}
		return nil, false
	}
	_ = http.NewResponseController(w).SetReadDeadline(time.Time{})
	return body, true
}

func (s *Server) serveSYN(w http.ResponseWriter, r *http.Request) {
	body, ok := s.readBody(w, r, maxSynBody)
	if !ok {
		return
	}
	frames, err := decodeAll(body)
	if err != nil || len(frames) == 0 || frames[0].Type != frame.SYN {
		refuse(w, http.StatusBadRequest, "a new session starts with a SYN")
		return
	}
	peer, err := decodeSyn(frames[0].Payload)
	if err != nil {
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
			refuse(w, http.StatusUnauthorized, "missing bearer token")
			return
		}
		if _, err := verify(r.Context(), token); err != nil {
			refuse(w, http.StatusUnauthorized, "unauthorized")
			return
		}
	}
	// Sessions opened without a token have their own limits while they are
	// not yet in use, on top of the shared one: such a session counts there
	// from its SYN to its first request.
	source := wscarrier.SourceOf(r)
	limited := s.cfg.Admission.Verify == nil
	if limited && !s.reserve() {
		w.Header().Set("Retry-After", "1")
		refuse(w, http.StatusServiceUnavailable, "too many carrier sessions not yet in use")
		return
	}
	if !s.cfg.Admission.Acquire(source) {
		if limited {
			s.unreserve()
		}
		w.Header().Set("Retry-After", "1")
		refuse(w, http.StatusServiceUnavailable, "too many carrier sessions")
		return
	}
	s.unconfirmed.Add(1)

	var id [sessionIDLen]byte
	var key [sessionKeyLen]byte
	_, _ = rand.Read(id[:])
	_, _ = rand.Read(key[:])
	sess := &session{
		source:   source,
		limited:  limited,
		srv:      s,
		lastSeen: time.Now(),
		pollCh:   make(chan struct{}),
	}
	peerWindow := peer.window
	if peerWindow == 0 {
		peerWindow = DefaultWindow
	}
	var local net.Addr = sessionAddr{s.path}
	if a, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		local = a
	}
	sess.p = newPipe(s.window, peerWindow, local, remoteAddr(r))
	sess.p.onClose = sess.closedLocally
	answer := synParams{version: protocolVersion, window: s.window, maxBody: uint32(s.maxBody), session: id, key: key}
	sess.id = answer.sessionID()
	sess.key = answer.sessionKey()
	sess.keyRaw = key

	s.mu.Lock()
	s.sessions[sess.id] = sess
	s.mu.Unlock()

	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write((&frame.Frame{Type: frame.SYN, Payload: answer.encode()}).AppendTo(nil))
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

func (s *Server) serveSession(w http.ResponseWriter, r *http.Request, id string) {
	sess := s.lookup(id)
	unknown := func() { refuse(w, http.StatusNotFound, "unknown or expired session") }
	body := http.MaxBytesReader(w, r.Body, s.maxBody)
	// The session's key comes in KeyHeader and, for a path that drops headers
	// it does not know, in a KEY frame leading the body. Without it in the
	// header, the broker reads only that leading frame -- for any ID, known or
	// not -- and answers as for a session that does not exist unless it
	// carries the key. A request without the key touches nothing.
	headerOK := sess != nil && subtle.ConstantTimeCompare([]byte(r.Header.Get(KeyHeader)), []byte(sess.key)) == 1
	var lead []byte
	if !headerOK {
		lead = make([]byte, keyFrameLen)
		if _, err := io.ReadFull(body, lead); err != nil {
			unknown()
			return
		}
		f, n, err := frame.Decode(lead)
		if err != nil || n != keyFrameLen || f.Type != frame.KEY || sess == nil ||
			subtle.ConstantTimeCompare(f.Payload, sess.keyRaw[:]) != 1 {
			unknown()
			return
		}
	}
	// The request carries the key. It keeps the session from expiring from
	// here on, while the rest of its body arrives.
	sess.begin()
	defer sess.end()
	rest, err := io.ReadAll(body)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			refuse(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("request body over %d bytes", s.maxBody))
		} else {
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
	sess.confirm()

	var poll *pollParams
	var buffered bool
	for _, f := range frames {
		switch f.Type {
		case frame.DATA:
			sess.p.onData(f.DataOff, f.Payload)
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

// confirm marks the session in use and, the first time, hands its pipe to the
// listener's Accept. The first request after the SYN is the proof the client
// got the SYN's answer; a session never confirmed is never seen above.
func (sess *session) confirm() {
	sess.mu.Lock()
	first := !sess.confirmed && !sess.removed
	if first {
		sess.confirmed = true
	}
	sess.mu.Unlock()
	if !first {
		return
	}
	sess.srv.unconfirmed.Add(-1)
	if sess.limited {
		sess.srv.unreserve()
	}
	go func() {
		if err := sess.srv.cfg.Admission.Deliver(context.Background(), sess.p); err != nil {
			sess.srv.remove(sess, err)
		}
	}()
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
	if sess.p.finished() {
		sess.srv.remove(sess, net.ErrClosed)
	}
}

// expired reports whether the session has gone unused past its lifetime:
// unconfirmed sessions get unconfirmedTTL, confirmed ones twice their hold
// time plus slack.
func (sess *session) expired(now time.Time) bool {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.inflight > 0 {
		return false
	}
	ttl := unconfirmedTTL
	if sess.confirmed {
		hold := sess.hold
		if hold == 0 {
			hold = DefaultHold
		}
		ttl = 2*hold + sess.srv.idleSlack()
	}
	return now.Sub(sess.lastSeen) > ttl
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
	if !already && !sess.confirmed {
		s.unconfirmed.Add(-1)
		if sess.limited {
			s.unreserve()
		}
	}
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
	s.cfg.Admission.Release(sess.source)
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
			s.mu.Unlock()
			for _, sess := range stale {
				s.remove(sess, errSessionExpired)
			}
		}
	}
}
