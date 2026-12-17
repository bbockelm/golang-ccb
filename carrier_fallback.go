package ccbserver

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/bbockelm/golang-ccb/transport/carrier"
	"github.com/bbockelm/golang-ccb/transport/httpcarrier"
	"github.com/bbockelm/golang-ccb/transport/wscarrier"
	"github.com/bbockelm/golang-ccb/transport/wtcarrier"
)

// fallbackRetry is how long a WebSocket carrier that fell back to HTTPS keeps
// doing so before its next dial tries the WebSocket again.
const fallbackRetry = time.Hour

// pollURL is a WebSocket or WebTransport carrier URL spelled for the HTTPS
// carrier: the same endpoint, which the broker serves them all on.
func pollURL(wsURL string) string {
	wsURL = wtcarrier.WebSocketURL(wsURL)
	if rest, ok := strings.CutPrefix(wsURL, "wss://"); ok {
		return "https://" + rest
	}
	if rest, ok := strings.CutPrefix(wsURL, "ws://"); ok {
		return "http://" + rest
	}
	return wsURL
}

// webTransportURL is a wss:// carrier URL spelled for the WebTransport carrier.
func webTransportURL(wsURL string) string {
	if rest, ok := strings.CutPrefix(wsURL, "wss://"); ok {
		return wtcarrier.Scheme + "://" + rest
	}
	return wsURL
}

// fallbackSource dials the WebSocket carrier and, when the upgrade fails in
// the path (wscarrier.FailedInPath), the HTTPS carrier at the same URL. A
// refusal from the broker itself does not fall back. Once it has fallen back
// it stays on HTTPS for fallbackRetry, then tries the WebSocket again on its
// next dial; a working pipe is never torn down to do so.
type fallbackSource struct {
	label string
	ws    carrier.DialFunc
	poll  carrier.DialFunc
	c     *carrierClient
	retry time.Duration

	mu     sync.Mutex
	since  time.Time // when it fell back; zero while on the WebSocket
	closed bool
}

func (c *carrierClient) fallbackSource(label string) *fallbackSource {
	return &fallbackSource{
		label: label,
		c:     c,
		retry: fallbackRetry,
		ws: func(ctx context.Context) (net.Conn, error) {
			return wscarrier.Dial(ctx, c.wsDialConfig())
		},
		poll: func(ctx context.Context) (net.Conn, error) {
			return httpcarrier.Dial(ctx, c.httpDialConfig(pollURL(c.ref.url)))
		},
	}
}

func (f *fallbackSource) Pipe(ctx context.Context) (net.Conn, error) {
	f.mu.Lock()
	closed, since := f.closed, f.since
	f.mu.Unlock()
	if closed {
		return nil, net.ErrClosed
	}
	if !since.IsZero() && time.Since(since) < f.retry {
		return f.poll(ctx)
	}
	conn, err := f.ws(ctx)
	if err == nil {
		if !since.IsZero() {
			f.c.log.Info("the WebSocket carrier works again; leaving the HTTPS fallback", "carrier", f.label)
			f.mu.Lock()
			f.since = time.Time{}
			f.mu.Unlock()
		}
		return conn, nil
	}
	if !wscarrier.FailedInPath(err) {
		return nil, err
	}
	conn, perr := f.poll(ctx)
	if perr != nil {
		return nil, fmt.Errorf("%w; the HTTPS fallback failed too: %w", err, perr)
	}
	f.c.log.Warn("the WebSocket upgrade failed in the path; carrying the tunnel over HTTPS requests instead (CCB_CARRIER_FALLBACK)",
		"carrier", f.label, "reason", err, "https", pollURL(f.c.ref.url), "retry_websocket_after", f.retry)
	f.mu.Lock()
	f.since = time.Now()
	f.mu.Unlock()
	return conn, nil
}

func (f *fallbackSource) Describe() string { return f.label }

func (f *fallbackSource) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

// fallenBack reports whether the source is currently on the HTTPS carrier.
func (f *fallbackSource) fallenBack() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return !f.since.IsZero()
}
