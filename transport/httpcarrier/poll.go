package httpcarrier

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bbockelm/golang-ccb/transport/frame"
	"github.com/bbockelm/golang-ccb/transport/wscarrier"
)

// DialConfig configures the client (inside CCB) side.
type DialConfig struct {
	// URL is the carrier endpoint, "https://host[:port]/ccb/tunnel". http:// is
	// for tests, and for a plain-HTTP forward proxy with no CONNECT; through a
	// proxy it is refused unless Unauthenticated is set, because the proxy
	// would read the token in the clear.
	URL string
	// Token is the bearer token to present. If empty, TokenSource is used.
	Token string
	// TokenSource supplies the bearer token when Token is empty.
	TokenSource wscarrier.TokenSource
	// Unauthenticated presents no credential at all.
	Unauthenticated bool
	// TLS configures the client TLS (CA roots, etc.).
	TLS *tls.Config
	// Proxy selects the HTTP proxy, in the form http.Transport.Proxy takes. Nil
	// means the environment (HTTPS_PROXY / HTTP_PROXY / NO_PROXY), re-read per
	// request; wscarrier.NoProxy disables proxying. https:// is reached through
	// CONNECT and http:// with absolute-URI forward requests.
	Proxy func(*http.Request) (*url.URL, error)
	// HandshakeTimeout bounds opening the session (default 30s).
	HandshakeTimeout time.Duration
	// Hold is how long the server may hold a poll with nothing to return
	// (default DefaultHold). The client lowers it if held polls keep failing
	// at the same elapsed time.
	Hold time.Duration
	// Window is this side's receive window (default DefaultWindow).
	Window int
	// Grace is how long transient request failures are retried before the
	// pipe fails (default DefaultGrace).
	Grace time.Duration
	// MaxStall is the longest a streamed poll may go without delivering a
	// byte. The broker writes a HEARTBEAT more often than that, so a poll that
	// stalls is one something in the path is holding back: the client drops it
	// and polls in buffered mode, where a response ends as soon as it has
	// anything. It bounds how long any downstream byte can wait, so it must be
	// below the ping wait of whatever runs over the carrier: use
	// StallBound(pingWait). The default, DefaultMaxStall, suits yamux's
	// default 10 s ping wait (its ConnectionWriteTimeout); a caller whose ping
	// wait is shorter must set this.
	MaxStall time.Duration
	// Logger receives the carrier's notable events: a switch to buffered
	// polling, a lowered hold time, retried failures. Nil discards them.
	Logger *slog.Logger
	// Transport, if set, carries the requests instead of a transport built from
	// TLS and Proxy.
	Transport http.RoundTripper

	// For tests: the buffered-mode retry interval, the buffering threshold,
	// the first retry after a stall, and the budget for retrying a refused SYN.
	bufferedRetry   time.Duration
	bufferDetectMin time.Duration
	stallRetry      time.Duration
	synRetryBudget  time.Duration
	// receiveKeepalive overrides the package's receiveKeepalive (tests).
	receiveKeepalive time.Duration
}

func (cfg DialConfig) proxyFunc() func(*http.Request) (*url.URL, error) {
	if cfg.Proxy != nil {
		return cfg.Proxy
	}
	return wscarrier.ProxyFromEnvironment
}

// ResolvedProxy reports the proxy this config would reach cfg.URL through, or
// nil for a direct dial. It refuses an http:// endpoint through a proxy when a
// token would be sent: a forward proxy reads every request in the clear.
func (cfg DialConfig) ResolvedProxy() (*url.URL, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil {
		return nil, fmt.Errorf("httpcarrier: bad URL %q: %w", cfg.URL, err)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, fmt.Errorf("httpcarrier: unsupported URL scheme %q in %q (want https:// or http://)", u.Scheme, cfg.URL)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("httpcarrier: URL %q names no host", cfg.URL)
	}
	proxyURL, err := cfg.proxyFunc()(&http.Request{URL: u, Header: http.Header{}})
	if err != nil {
		return nil, fmt.Errorf("httpcarrier: resolving proxy for %s: %w", cfg.URL, err)
	}
	if proxyURL != nil && u.Scheme == "http" && !cfg.Unauthenticated {
		return nil, fmt.Errorf("httpcarrier: %s cannot be reached through proxy %s with a bearer token: "+
			"the proxy would read it in the clear; use https://, or CCB_CARRIER_AUTH = none", cfg.URL, proxyURL.Redacted())
	}
	return proxyURL, nil
}

// StatusError is a carrier request answered with something other than 200.
// FromBroker reports whether the answer came from the broker (it carried
// wscarrier.MarkerHeader) rather than something in the path.
type StatusError struct {
	URL        string
	StatusCode int
	FromBroker bool
	Reason     string // the broker's ERROR frame, when it sent one
	Location   string // where a redirect pointed; redirects are not followed
	// RetryAfter is the broker's Retry-After, for a 503, in whole seconds.
	RetryAfter time.Duration
}

func (e *StatusError) Error() string {
	who := "something in the path (not the broker)"
	if e.FromBroker {
		who = "the broker"
	}
	msg := fmt.Sprintf("httpcarrier: %s answered %s with %d %s", who, e.URL, e.StatusCode, http.StatusText(e.StatusCode))
	if e.StatusCode == http.StatusUnauthorized && e.FromBroker {
		msg += ": unauthorized (bad or missing token)"
	}
	if e.Reason != "" {
		msg += ": " + e.Reason
	}
	if e.Redirect() {
		msg += fmt.Sprintf(": a redirect to %q, which the carrier does not follow", e.Location)
	}
	return msg
}

// Redirect reports whether the answer was a redirect.
func (e *StatusError) Redirect() bool { return e.StatusCode >= 300 && e.StatusCode < 400 }

// BrokerRetryAfter is how long the broker asked this node to wait: the
// Retry-After of a 503 the broker itself sent, or 0.
func (e *StatusError) BrokerRetryAfter() time.Duration {
	if e.FromBroker && e.StatusCode == http.StatusServiceUnavailable {
		return e.RetryAfter
	}
	return 0
}

// brokerRetryAfter is the broker's Retry-After carried by err, or 0.
func brokerRetryAfter(err error) time.Duration {
	var se *StatusError
	if errors.As(err, &se) {
		return se.BrokerRetryAfter()
	}
	return 0
}

// retryWait is how long to wait for a Retry-After of d: d, which is a
// minimum, and wscarrier.RetryJitter more.
func retryWait(d time.Duration) time.Duration {
	return d + wscarrier.RetryJitter(d)
}

// final reports whether retrying cannot help: the broker itself refused.
func (e *StatusError) final() bool {
	return e.FromBroker && e.StatusCode >= 400 && e.StatusCode < 500
}

// Dial opens a session with the broker at cfg.URL and returns it as a net.Conn
// byte pipe. transport/carrier wraps it in a yamux client.
func Dial(ctx context.Context, cfg DialConfig) (net.Conn, error) {
	c, err := newClient(ctx, cfg)
	if err != nil {
		return nil, err
	}
	c.start()
	return c, nil
}

// client is one session, seen from the inside broker.
type client struct {
	*pipe
	cfg     DialConfig
	hc      *http.Client
	ownTr   *http.Transport // closed with the session when Dial built it
	sessURL string
	sessKey string       // sent with every request; see KeyHeader
	maxBody atomic.Int64 // the broker's request-body limit, raised by its ACKs
	// liftWindow: the window started at the unauthenticated size by default,
	// and grows to DefaultWindow once the broker's ACKs show it authorized us.
	liftWindow bool
	log        *slog.Logger

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	lastOK     atomic.Int64 // unix nanos of the last successful exchange
	refusedAt  atomic.Int64 // unix nanos of the last refusal with a Retry-After
	failures   atomic.Int64 // exchanges that failed and were retried
	advertised atomic.Uint64
	// reported is the received offset the last request carried, and
	// lastRequest (unix nanos) when the last request started. rxBytes counts
	// response bytes read off the wire, as they arrive rather than a frame at
	// a time; rxAtRequest is its value when the last request started.
	reported    atomic.Uint64
	lastRequest atomic.Int64
	rxBytes     atomic.Uint64
	rxAtRequest atomic.Uint64

	// Written only by the poll loop; atomic so they can be observed.
	hold atomic.Int64 // time.Duration
	// Whether the path buffers responses, so polls are made in buffered mode.
	buffered      atomic.Bool
	stalls        atomic.Int64 // streamed polls dropped for delivering nothing
	bufferedSince time.Time
	bufferedFor   time.Duration // how long to stay in buffered mode before streaming again
	stallBackoff  time.Duration // the next bufferedFor after a stall
	lastFail      time.Duration
	holdLowered   time.Time // when adaptHold last lowered the hold; zero if it has not
}

func resolveDial(cfg DialConfig) DialConfig {
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = 30 * time.Second
	}
	if cfg.Hold <= 0 {
		cfg.Hold = DefaultHold
	}
	cfg.Hold = min(max(cfg.Hold, minHold), MaxHold)
	if cfg.Window <= 0 {
		cfg.Window = DefaultWindow
		if cfg.Unauthenticated {
			// The same buffer a WebSocket carrier allows an unauthenticated
			// peer for one message.
			cfg.Window = wscarrier.DefaultUnauthReadLimit
		}
	}
	if cfg.Grace <= 0 {
		cfg.Grace = DefaultGrace
	}
	if cfg.bufferedRetry <= 0 {
		cfg.bufferedRetry = bufferedRetry
	}
	if cfg.bufferDetectMin <= 0 {
		cfg.bufferDetectMin = bufferDetectMin
	}
	if cfg.MaxStall <= 0 {
		cfg.MaxStall = DefaultMaxStall
	}
	if cfg.stallRetry <= 0 {
		cfg.stallRetry = stallRetry
	}
	if cfg.synRetryBudget <= 0 {
		cfg.synRetryBudget = synRetryBudget
	}
	if cfg.receiveKeepalive <= 0 {
		cfg.receiveKeepalive = receiveKeepalive
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	return cfg
}

// httpClient builds the HTTP client for cfg. The transport offers HTTP/2, which
// lets the poll and the sender share one connection.
func httpClient(cfg DialConfig) (*http.Client, *http.Transport) {
	if cfg.Transport != nil {
		return &http.Client{Transport: cfg.Transport, CheckRedirect: noRedirects}, nil
	}
	tr := &http.Transport{
		Proxy: cfg.proxyFunc(),
		// A copy: offering HTTP/2 adds "h2" to the config's NextProtos, and
		// the caller's config is shared with other dials.
		TLSClientConfig:     cfg.TLS.Clone(),
		ForceAttemptHTTP2:   true,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 30 * time.Second,
		DialContext:         (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
	}
	return &http.Client{Transport: tr, CheckRedirect: noRedirects}, tr
}

// noRedirects makes the client return a redirect as the answer rather than
// follow it: redirects are not followed, and statusError reports one.
func noRedirects(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

func newClient(ctx context.Context, cfg DialConfig) (*client, error) {
	if cfg.URL == "" {
		return nil, fmt.Errorf("httpcarrier: DialConfig.URL is required")
	}
	liftWindow := cfg.Window <= 0 && cfg.Unauthenticated
	cfg = resolveDial(cfg)
	proxyURL, err := cfg.ResolvedProxy()
	if err != nil {
		return nil, err
	}
	hc, tr := httpClient(cfg)
	syn, err := openSessionRetrying(ctx, cfg, hc)
	if err != nil {
		if tr != nil {
			tr.CloseIdleConnections()
		}
		return nil, fmt.Errorf("%w (%s)", err, wscarrier.RouteDescription(proxyURL))
	}
	sessURL := strings.TrimSuffix(cfg.URL, "/") + "/" + syn.sessionID()
	c := &client{
		pipe:       newPipe(uint64(cfg.Window), syn.window, sessionAddr{"client"}, sessionAddr{cfg.URL}),
		liftWindow: liftWindow,
		cfg:        cfg,
		hc:         hc,
		ownTr:      tr,
		sessURL:    sessURL,
		sessKey:    syn.sessionKey(),
		log:        cfg.Logger.With("carrier", cfg.URL),
	}
	c.hold.Store(int64(cfg.Hold))
	c.maxBody.Store(int64(syn.maxBody))
	if c.maxBody.Load() <= bodySlack {
		c.maxBody.Store(DefaultUnauthMaxBody)
	}
	c.ctx, c.cancel = context.WithCancel(context.Background())
	c.markOK()
	c.advertised.Store(uint64(cfg.Window)) // the limit the SYN implied
	c.lastRequest.Store(time.Now().UnixNano())
	c.onClose = c.closing
	return c, nil
}

// openSessionRetrying opens a session, retrying a SYN the broker refuses as
// busy (503) no sooner than the Retry-After it gives, with jitter, for up to
// synRetryBudget in all. A node refused in a burst -- many redialling after a
// broker restart -- gets in within seconds rather than at its next redial. A
// Retry-After longer than what is left of the budget ends the retries at
// once: the error returned carries it, for the caller to honour.
func openSessionRetrying(ctx context.Context, cfg DialConfig, hc *http.Client) (synParams, error) {
	deadline := time.Now().Add(cfg.synRetryBudget)
	for {
		syn, err := openSession(ctx, cfg, hc)
		var se *StatusError
		if err == nil || !errors.As(err, &se) || se.StatusCode != http.StatusServiceUnavailable || !se.FromBroker {
			return syn, err
		}
		ask := se.RetryAfter
		if ask <= 0 {
			ask = time.Second
		}
		left := time.Until(deadline)
		if ask > left {
			return syn, err
		}
		wait := min(retryWait(ask), left)
		t := time.NewTimer(wait)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return syn, err
		}
	}
}

// openSession sends the SYN and returns the broker's answer.
func openSession(ctx context.Context, cfg DialConfig, hc *http.Client) (synParams, error) {
	var token string
	if !cfg.Unauthenticated {
		token = cfg.Token
		if token == "" && cfg.TokenSource != nil {
			t, err := cfg.TokenSource(ctx)
			if err != nil {
				return synParams{}, fmt.Errorf("httpcarrier: token source: %w", err)
			}
			token = t
		}
	}
	syn := (&frame.Frame{Type: frame.SYN, Payload: synParams{version: protocolVersion, window: uint64(resolveDial(cfg).Window)}.encode()}).AppendTo(nil)
	hctx, cancel := context.WithTimeout(ctx, cfg.HandshakeTimeout)
	defer cancel()
	req, err := newRequest(hctx, cfg.URL, "", syn)
	if err != nil {
		return synParams{}, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return synParams{}, fmt.Errorf("httpcarrier: opening a session at %s: %w", cfg.URL, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return synParams{}, fmt.Errorf("httpcarrier: reading the session answer from %s: %w", cfg.URL, err)
	}
	if serr := statusError(cfg.URL, resp, body); serr != nil {
		return synParams{}, serr
	}
	frames, err := decodeAll(body)
	if err != nil {
		return synParams{}, fmt.Errorf("httpcarrier: the session answer from %s: %w", cfg.URL, err)
	}
	for _, f := range frames {
		if f.Type == frame.SYN {
			return decodeSyn(f.Payload)
		}
	}
	return synParams{}, fmt.Errorf("httpcarrier: the session answer from %s carried no SYN", cfg.URL)
}

// newRequest builds a carrier POST. key is the session's key, hex-encoded,
// sent with every request after the SYN, both in KeyHeader and as a KEY frame
// leading the body, for a path that drops headers it does not know; "" for the
// SYN itself.
func newRequest(ctx context.Context, u, key string, body []byte) (*http.Request, error) {
	if key != "" {
		raw, err := hex.DecodeString(key)
		if err != nil {
			return nil, fmt.Errorf("httpcarrier: bad session key: %w", err)
		}
		body = append((&frame.Frame{Type: frame.KEY, Payload: raw}).AppendTo(nil), body...)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("httpcarrier: %w", err)
	}
	if key != "" {
		req.Header.Set(KeyHeader, key)
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Cache-Control", "no-store")
	return req, nil
}

const contentType = "application/octet-stream"

// statusError returns nil for a 200 from the broker, and otherwise describes
// the answer. A 200 without the marker is something in the path pretending
// (a captive portal, a proxy's block page served as success).
func statusError(u string, resp *http.Response, body []byte) error {
	fromBroker := resp.Header.Get(wscarrier.MarkerHeader) == "1"
	if resp.StatusCode == http.StatusOK && fromBroker {
		return nil
	}
	e := &StatusError{URL: u, StatusCode: resp.StatusCode, FromBroker: fromBroker, Location: resp.Header.Get("Location"),
		RetryAfter: wscarrier.ParseRetryAfter(resp.Header)}
	if fromBroker {
		if frames, err := decodeAll(body); err == nil {
			for _, f := range frames {
				if f.Type == frame.Error {
					e.Reason = string(f.Payload)
				}
			}
		}
	}
	return e
}

func (c *client) start() {
	c.wg.Add(2)
	go c.pollLoop()
	go c.sendLoop()
	go func() {
		c.wg.Wait()
		if c.ownTr != nil {
			c.ownTr.CloseIdleConnections()
		}
	}()
}

// closing runs once, on Close: the sender gets a short while to deliver what is
// buffered and the FIN, and then everything stops.
func (c *client) closing() {
	go func() {
		t := time.NewTimer(5 * time.Second)
		defer t.Stop()
		select {
		case <-t.C:
		case <-c.ctx.Done():
		}
		c.cancel()
	}()
}

// BrokerNotBefore is when the broker said this node may open another
// session, when the pipe failed on a request the broker refused with a
// Retry-After: the time of that refusal plus its Retry-After. Zero
// otherwise.
func (c *client) BrokerNotBefore() time.Time {
	ask := brokerRetryAfter(c.failure())
	at := c.refusedAt.Load()
	if ask <= 0 || at == 0 {
		return time.Time{}
	}
	return time.Unix(0, at).Add(ask)
}

func (c *client) markOK() { c.lastOK.Store(time.Now().UnixNano()) }

// retry decides what a failed exchange means: false when the pipe has failed
// and the loop must stop, true when it should try again after the backoff.
func (c *client) retry(what string, err error, backoff *time.Duration) bool {
	if c.ctx.Err() != nil {
		return false
	}
	var se *StatusError
	if errors.As(err, &se) && se.final() {
		c.fail(err)
		c.cancel()
		return false
	}
	if errors.Is(err, errAckBeyondData) {
		c.fail(err)
		c.cancel()
		return false
	}
	c.failures.Add(1)
	since := time.Since(time.Unix(0, c.lastOK.Load()))
	if since > c.cfg.Grace {
		c.fail(fmt.Errorf("httpcarrier: no exchange with %s succeeded for %s; last error: %w", c.cfg.URL, since.Round(time.Second), err))
		c.cancel()
		return false
	}
	c.log.Debug("carrier request failed; retrying", "request", what, "error", err, "since_last_success", since.Round(time.Millisecond))
	wait := *backoff
	if ask := brokerRetryAfter(err); ask > 0 {
		// The broker said when to come back -- a first request that found no
		// slot, say -- so wait at least that long, with jitter, as Dial does
		// for a SYN. If that is past Grace, the pipe fails now, carrying the
		// broker's ask for whoever dials the next one.
		if ask > c.cfg.Grace-since {
			c.refusedAt.Store(time.Now().UnixNano())
			c.fail(fmt.Errorf("httpcarrier: the broker asked for %s before the next request, past this pipe's grace: %w", ask, err))
			c.cancel()
			return false
		}
		c.refusedAt.Store(time.Now().UnixNano())
		wait = retryWait(ask)
	}
	// Never wait past Grace: the pipe fails then, whatever the broker asked.
	wait = max(min(wait, c.cfg.Grace-since), 0)
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-t.C:
	case <-c.ctx.Done():
		return false
	}
	*backoff = min(*backoff*2, 5*time.Second)
	return true
}

const initialBackoff = 50 * time.Millisecond

// --- the poll loop: downstream data ---

// It runs until the pipe fails or the sender, having delivered this side's
// FIN after Close, stops everything. Polling continues after Close, and after
// the broker's FIN: the window updates the sender needs to deliver what is
// left arrive in poll responses.
func (c *client) pollLoop() {
	defer c.wg.Done()
	backoff := initialBackoff
	for c.ctx.Err() == nil {
		if c.failure() != nil {
			return
		}
		if c.buffered.Load() && time.Since(c.bufferedSince) >= c.bufferedFor {
			// Try streaming again: if the path still buffers, the next poll
			// stalls within MaxStall and the client is back in buffered mode.
			c.buffered.Store(false)
		}
		if !c.holdLowered.IsZero() && time.Since(c.holdLowered) >= c.cfg.bufferedRetry {
			// Whatever cut held polls may have gone: try the configured hold
			// again. adaptHold lowers it once more if not.
			c.hold.Store(int64(c.cfg.Hold))
			c.holdLowered = time.Time{}
		}
		start := time.Now()
		streamed := !c.buffered.Load()
		first, err := c.poll()
		elapsed := time.Since(start)
		if errors.Is(err, errStalled) {
			c.noteStall(elapsed)
			continue // not a failure: poll again at once, in buffered mode
		}
		if err != nil {
			c.adaptHold(elapsed)
			if !c.retry("poll", err, &backoff) {
				return
			}
			continue
		}
		backoff = initialBackoff
		c.lastFail = 0
		c.markOK()
		if streamed {
			c.stallBackoff = 0 // a streamed poll ran its course: stalls start over
		}
		c.noteTiming(start, first, elapsed)
	}
}

// errStalled is a streamed poll that delivered nothing for MaxStall.
var errStalled = errors.New("httpcarrier: a streamed poll delivered nothing")

// poll sends one POLL and applies its response as it streams in. It returns
// when the first frame of the response arrived.
//
// A streamed poll asks the broker for a HEARTBEAT every MaxStall/3 and is
// dropped, with errStalled, if MaxStall passes without a byte of it arriving.
// Through a path that holds responses back, every downstream byte waits for
// the response it rides in to end; the stall bound is what keeps that wait
// below a keepalive's ping wait, however the path behaves and whenever it
// changes.
func (c *client) poll() (time.Time, error) {
	ack := c.ackState()
	c.noteRequest(ack)
	hold := time.Duration(c.hold.Load())
	buffered := c.buffered.Load()
	pp := pollParams{hold: hold, ack: ack}
	if !buffered {
		pp.beat = max(c.cfg.MaxStall/3, minBeat)
	}
	body := pp.frame(buffered).AppendTo(nil)
	// The broker writes at least every hold; the slack covers a slow path. The
	// timers restart with every byte, so a long response that keeps
	// delivering is never cut.
	ctx, cancel := context.WithCancel(c.ctx)
	defer cancel()
	idle := hold + 30*time.Second
	timer := time.AfterFunc(idle, cancel)
	defer timer.Stop()
	var stalled atomic.Bool
	var watch *time.Timer
	if !buffered {
		watch = time.AfterFunc(c.cfg.MaxStall, func() { stalled.Store(true); cancel() })
		defer watch.Stop()
	}
	progress := func(n int) {
		timer.Reset(idle)
		if watch != nil {
			watch.Reset(c.cfg.MaxStall)
		}
		c.rxBytes.Add(uint64(n))
		if c.keepaliveTime() {
			c.poke() // the sender decides whether an ACK is due
		}
	}
	stall := func(err error) error {
		if stalled.Load() {
			return errStalled
		}
		return err
	}
	req, err := newRequest(ctx, c.sessURL, c.sessKey, body)
	if err != nil {
		return time.Time{}, err
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return time.Time{}, stall(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK || resp.Header.Get(wscarrier.MarkerHeader) != "1" {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		return time.Time{}, statusError(c.sessURL, resp, b)
	}
	var first time.Time
	r := frame.NewReader(&progressReader{r: resp.Body, progress: progress})
	for {
		f, err := r.Next()
		if errors.Is(err, io.EOF) {
			return first, nil
		}
		if err != nil {
			return first, stall(err)
		}
		if first.IsZero() {
			first = time.Now()
		}
		if err := c.apply(f); err != nil {
			return first, err
		}
		c.markOK() // a frame from the broker is progress, however the response ends
	}
}

// apply acts on one frame from the broker.
func (c *client) apply(f frame.Frame) error {
	switch f.Type {
	case frame.DATA:
		return c.onData(f.DataOff, f.Payload)
	case frame.ACK:
		a, err := decodeAck(f.Payload)
		if err != nil {
			return err
		}
		if a.maxBody > 0 && int64(a.maxBody) > c.maxBody.Load() {
			c.maxBody.Store(int64(a.maxBody)) // the broker now accepts more per request
			if c.liftWindow && a.maxBody > DefaultUnauthMaxBody {
				// The broker has authorized this side: use the full window too,
				// as a session with a token does, unless one was configured.
				c.lift(DefaultWindow, 0)
			}
		}
		return c.onAck(a)
	case frame.FIN:
		c.onFin(f.DataOff)
	case frame.Error:
		err := fmt.Errorf("httpcarrier: the broker ended the session: %s", f.Payload)
		c.fail(err)
		c.cancel()
		return err
	}
	return nil
}

// progressReader reports every read that returned bytes, and how many.
type progressReader struct {
	r        io.Reader
	progress func(n int)
}

func (p *progressReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	if n > 0 {
		p.progress(n)
	}
	return n, err
}

// noteStall switches to buffered mode after a streamed poll stalled.
//
// One stall may be a hiccup -- a retransmitted segment, a pause somewhere --
// rather than a path that holds responses back, so the client tries streaming
// again soon: after stallRetry, doubling with each stall that follows with no
// streamed poll completing in between, up to bufferedRetry.
func (c *client) noteStall(after time.Duration) {
	c.stalls.Add(1)
	if c.stallBackoff == 0 {
		c.stallBackoff = c.cfg.stallRetry
	}
	c.bufferedFor = c.stallBackoff
	c.stallBackoff = min(2*c.stallBackoff, c.cfg.bufferedRetry)
	c.buffered.Store(true)
	c.bufferedSince = time.Now()
	c.log.Info("a streamed poll delivered nothing for too long; polling in buffered mode (one round trip per burst of data) in case the path to the broker holds responses back",
		"stalled_after", after.Round(time.Millisecond), "max_stall", c.cfg.MaxStall, "retry_streaming_in", c.bufferedFor)
}

// noteTiming detects a path that buffers responses from a response that ended
// within MaxStall. A streamed response begins with a HEARTBEAT the broker
// flushes at once; if that first byte arrived only as the response ended, and
// the response took long enough to tell, something in the path held the
// response until it was complete.
func (c *client) noteTiming(start, first time.Time, elapsed time.Duration) {
	if c.buffered.Load() || first.IsZero() || elapsed < c.cfg.bufferDetectMin {
		return
	}
	end := start.Add(elapsed)
	if end.Sub(first) > elapsed/10 {
		return // the first byte came well before the end
	}
	c.bufferedFor = c.cfg.bufferedRetry
	c.buffered.Store(true)
	c.bufferedSince = time.Now()
	c.log.Info("the path to the broker buffers responses; polling in buffered mode (one round trip per burst of data)",
		"first_byte_after", first.Sub(start).Round(time.Millisecond), "retry_streaming_in", c.cfg.bufferedRetry)
}

// adaptHold lowers the hold time when held polls fail at a consistent elapsed
// time: something in the path (a load balancer's idle timeout, typically) is
// cutting them, and holding for less avoids it.
func (c *client) adaptHold(elapsed time.Duration) {
	if elapsed < minHold {
		c.lastFail = 0 // too quick to be a cut hold: an ordinary failure
		return
	}
	prev := c.lastFail
	c.lastFail = elapsed
	if prev == 0 {
		return
	}
	diff := elapsed - prev
	if diff < 0 {
		diff = -diff
	}
	if diff > max(time.Second, prev/10) {
		return
	}
	if lowered := max(elapsed*8/10, minHold); lowered < time.Duration(c.hold.Load()) {
		c.log.Info("held polls keep failing after the same time; lowering the hold time",
			"failed_after", elapsed.Round(time.Millisecond), "hold", lowered.Round(time.Millisecond))
		c.hold.Store(int64(lowered))
		c.holdLowered = time.Now()
		c.lastFail = 0
	}
}

// --- the sender loop: upstream data ---

func (c *client) sendLoop() {
	defer c.wg.Done()
	backoff := initialBackoff
	finSent := false
	for {
		ch := c.wait()
		if c.ctx.Err() != nil || c.failure() != nil {
			return
		}
		out := c.sendable(0, int(c.maxBody.Load())-bodySlack)
		ack := c.ackState()
		ackDue := ack.limit-c.advertised.Load() >= uint64(c.cfg.Window)/4 || c.keepaliveDue(ack)
		finDue := out.fin && !finSent
		if len(out.data) == 0 && !finDue && !ackDue {
			if out.fin && finSent {
				c.cancel() // closed, and the FIN is delivered
				return
			}
			select {
			case <-ch:
			case <-c.ctx.Done():
				return
			}
			continue
		}
		c.noteRequest(ack)
		body := ack.frame().AppendTo(nil)
		for off := 0; off < len(out.data); off += chunk {
			end := min(off+chunk, len(out.data))
			f := frame.Frame{Type: frame.DATA, DataOff: out.start + uint64(off), Payload: out.data[off:end]}
			body = f.AppendTo(body)
		}
		if out.fin {
			body = (&frame.Frame{Type: frame.FIN, DataOff: out.finOff}).AppendTo(body)
		}
		if err := c.send(body); err != nil {
			if !c.retry("send", err, &backoff) {
				return
			}
			continue
		}
		backoff = initialBackoff
		c.markOK()
		if out.fin {
			finSent = true
		}
	}
}

// noteRequest records the receive state a request about to start carries.
func (c *client) noteRequest(ack ackParams) {
	c.advertised.Store(ack.limit)
	c.reported.Store(ack.recvd)
	c.rxAtRequest.Store(c.rxBytes.Load())
	c.lastRequest.Store(time.Now().UnixNano())
}

// keepaliveTime reports whether the last request started at least a hold
// plus receiveKeepalive ago. A request ends at most a hold after it starts,
// and the broker's idle clock runs from the end of the last one, so until
// then a session with a request in its usual cycle needs nothing more.
func (c *client) keepaliveTime() bool {
	after := time.Duration(c.hold.Load()) + c.cfg.receiveKeepalive
	return time.Since(time.Unix(0, c.lastRequest.Load())) >= after
}

// keepaliveDue reports whether bytes have arrived since the last request and
// it is keepaliveTime: the broker has seen no request while this side was
// still receiving.
func (c *client) keepaliveDue(ack ackParams) bool {
	if c.rxBytes.Load() == c.rxAtRequest.Load() && ack.recvd == c.reported.Load() && ack.limit == c.advertised.Load() {
		return false
	}
	return c.keepaliveTime()
}

// send posts one sender request and applies the broker's ACK.
func (c *client) send(body []byte) error {
	ctx, cancel := context.WithTimeout(c.ctx, 60*time.Second)
	defer cancel()
	req, err := newRequest(ctx, c.sessURL, c.sessKey, body)
	if err != nil {
		return err
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if serr := statusError(c.sessURL, resp, b); serr != nil {
		return serr
	}
	frames, err := decodeAll(b)
	if err != nil {
		return err
	}
	for _, f := range frames {
		if err := c.apply(f); err != nil {
			return err
		}
	}
	return nil
}
